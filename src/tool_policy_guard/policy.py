"""Declarative tool policy: which tools an agent may call, and with what.

A policy is a small data structure, not code paths scattered through the
agent: per tool, the required and optional arguments and a validator for
each. Anything not described is denied, so a new tool cannot be called by
accident.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

Validator = Callable[[Any], None]


class PolicyDenied(Exception):
    """A tool call was refused by policy.

    `reason` is written to be safe to show a model or a log: it says what
    rule failed, never the secret value that failed it.
    """

    def __init__(self, tool: str, reason: str) -> None:
        super().__init__(f"tool {tool!r} denied: {reason}")
        self.tool = tool
        self.reason = reason


# --------------------------------------------------------------- validators
# Each raises ValueError with a short, value-free message.


def one_of(choices: List[Any]) -> Validator:
    allowed = list(choices)

    def check(value: Any) -> None:
        if value not in allowed:
            raise ValueError(f"must be one of {allowed}")

    check.spec = {"type": "one_of", "values": allowed}
    return check


def between(low: float, high: float) -> Validator:
    def check(value: Any) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("must be a number")
        if not low <= value <= high:
            raise ValueError(f"must be between {low} and {high}")

    check.spec = {"type": "between", "low": low, "high": high}
    return check


def matches(pattern: str) -> Validator:
    compiled = re.compile(pattern)

    def check(value: Any) -> None:
        if not isinstance(value, str):
            raise ValueError("must be a string")
        if not compiled.fullmatch(value):
            raise ValueError("does not match the required format")

    check.spec = {"type": "matches", "pattern": pattern}
    return check


def max_len(limit: int) -> Validator:
    def check(value: Any) -> None:
        if not isinstance(value, str):
            raise ValueError("must be a string")
        if len(value) > limit:
            raise ValueError(f"must be at most {limit} characters")

    check.spec = {"type": "max_len", "limit": limit}
    return check


def path_under(prefix: str) -> Validator:
    """Allow relative paths that stay under `prefix` and contain no '..'."""
    root = prefix.rstrip("/") + "/"

    def check(value: Any) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("must be a non-empty path")
        if value.startswith("/"):
            raise ValueError("must be a relative path")
        if ".." in value.split("/"):
            raise ValueError("must not contain '..'")
        if not (value + "/").startswith(root) and value != prefix.rstrip("/"):
            raise ValueError(f"must be under {prefix}")

    check.spec = {"type": "path_under", "prefix": prefix}
    return check


def non_empty(value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("must be a non-empty string")


non_empty.spec = {"type": "non_empty"}


# ------------------------------------------------------- validators as data
# The named validators carry a spec so a policy can be written in JSON, read
# into Python, and written back out without losing anything.

_SPEC_BUILDERS = {
    "one_of": lambda spec: one_of(spec["values"]),
    "between": lambda spec: between(spec["low"], spec["high"]),
    "matches": lambda spec: matches(spec["pattern"]),
    "max_len": lambda spec: max_len(spec["limit"]),
    "path_under": lambda spec: path_under(spec["prefix"]),
    "non_empty": lambda spec: non_empty,
}


def _spec_of(validator: Validator) -> dict:
    spec = getattr(validator, "spec", None)
    if isinstance(spec, dict):
        return dict(spec)
    return {"type": "custom", "name": getattr(validator, "__name__", "anonymous")}


def _validator_from_spec(spec: Any, where: str) -> Validator:
    if not isinstance(spec, dict):
        raise ValueError(f"{where}: a validator must be an object with a type")
    kind = spec.get("type")
    if not isinstance(kind, str):
        raise ValueError(f"{where}: missing validator type")
    if kind == "custom":
        raise ValueError(
            f"{where}: custom validators cannot be loaded from data; define that tool in Python"
        )
    builder = _SPEC_BUILDERS.get(kind)
    if builder is None:
        known = ", ".join(sorted(_SPEC_BUILDERS))
        raise ValueError(f"{where}: unknown validator type {kind!r}; known: {known}")
    try:
        return builder(spec)
    except KeyError as exc:
        raise ValueError(f"{where}: {kind} needs {exc.args[0]!r}") from None
    except (TypeError, ValueError, re.error) as exc:
        raise ValueError(f"{where}: {kind}: {exc}") from None


def _validators_from_specs(specs: Any, where: str) -> Dict[str, Validator]:
    if not isinstance(specs, dict):
        raise ValueError(f"{where}: must be an object of argument names to validators")
    return {name: _validator_from_spec(spec, f"{where}.{name}") for name, spec in specs.items()}


# ------------------------------------------------------------------- policy


@dataclass
class ToolPolicy:
    """Rules for one tool."""

    name: str
    arguments: Dict[str, Validator] = field(default_factory=dict)
    optional: Dict[str, Validator] = field(default_factory=dict)
    allow_extra_arguments: bool = False

    def validate(self, args: Dict[str, Any]) -> None:
        missing = [name for name in self.arguments if name not in args]
        if missing:
            raise PolicyDenied(
                self.name, "missing required argument(s): " + ", ".join(sorted(missing))
            )

        known = set(self.arguments) | set(self.optional)
        extra = [name for name in args if name not in known]
        if extra and not self.allow_extra_arguments:
            raise PolicyDenied(
                self.name, "unexpected argument(s): " + ", ".join(sorted(extra))
            )

        for name, validator in list(self.arguments.items()) + list(self.optional.items()):
            if name not in args:
                continue
            try:
                validator(args[name])
            except PolicyDenied:
                raise
            except ValueError as exc:
                raise PolicyDenied(self.name, f"argument {name!r}: {exc}") from None
            except Exception as exc:  # noqa: BLE001 - a validator bug must deny, not crash
                # Fail closed: an unexpected error in a validator is a denial,
                # never a pass and never an exception that skips the audit log.
                raise PolicyDenied(
                    self.name,
                    f"argument {name!r}: validator raised {type(exc).__name__}",
                ) from None


class Policy:
    """A set of tool rules. Unknown tools are denied."""

    def __init__(self) -> None:
        self._tools: Dict[str, ToolPolicy] = {}

    def allow(
        self,
        name: str,
        arguments: Optional[Dict[str, Validator]] = None,
        optional: Optional[Dict[str, Validator]] = None,
        allow_extra_arguments: bool = False,
    ) -> ToolPolicy:
        if not name:
            raise ValueError("tool name must not be empty")
        arguments = dict(arguments or {})
        optional = dict(optional or {})
        both = sorted(set(arguments) & set(optional))
        if both:
            raise ValueError(
                f"tool {name!r}: argument(s) {', '.join(both)} declared both required and optional"
            )
        for label, validators in (("required", arguments), ("optional", optional)):
            for arg_name, validator in validators.items():
                if not callable(validator):
                    raise TypeError(
                        f"tool {name!r}: the {label} validator for {arg_name!r} is not callable"
                    )
        tool = ToolPolicy(
            name=name,
            arguments=arguments,
            optional=optional,
            allow_extra_arguments=allow_extra_arguments,
        )
        self._tools[name] = tool
        return tool

    def deny(self, name: str) -> None:
        self._tools.pop(name, None)

    def get(self, name: str) -> Optional[ToolPolicy]:
        return self._tools.get(name)

    def tools(self) -> List[str]:
        return sorted(self._tools)

    def validate(self, tool: str, args: Dict[str, Any]) -> None:
        policy = self._tools.get(tool)
        if policy is None:
            raise PolicyDenied(tool, "tool is not allowed by this policy")
        policy.validate(dict(args))

    def to_dict(self) -> dict:
        """Serialise to the same shape from_dict() reads."""
        return {
            "version": 1,
            "tools": {
                name: {
                    "required": {
                        arg: _spec_of(validator)
                        for arg, validator in sorted(policy.arguments.items())
                    },
                    "optional": {
                        arg: _spec_of(validator)
                        for arg, validator in sorted(policy.optional.items())
                    },
                    "allow_extra_arguments": policy.allow_extra_arguments,
                }
                for name, policy in sorted(self._tools.items())
            },
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Policy":
        """Build a policy from the JSON shape to_dict() produces."""
        if not isinstance(data, dict):
            raise ValueError("a policy must be a JSON object")
        unknown_top = sorted(set(data) - {"version", "tools", "rate_limit"})
        if unknown_top:
            raise ValueError(f"unknown top-level key(s): {', '.join(unknown_top)}")
        tools = data.get("tools")
        if not isinstance(tools, dict):
            raise ValueError("a policy needs a 'tools' object")

        policy = cls()
        for name, spec in tools.items():
            where = f"tools.{name}"
            if not isinstance(spec, dict):
                raise ValueError(f"{where}: must be an object")
            unknown = sorted(set(spec) - {"required", "optional", "allow_extra_arguments"})
            if unknown:
                raise ValueError(f"{where}: unknown key(s): {', '.join(unknown)}")
            policy.allow(
                name,
                arguments=_validators_from_specs(spec.get("required", {}), f"{where}.required"),
                optional=_validators_from_specs(spec.get("optional", {}), f"{where}.optional"),
                allow_extra_arguments=bool(spec.get("allow_extra_arguments", False)),
            )
        return policy

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        """Read a policy JSON file."""
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except OSError as exc:
            raise ValueError(f"could not read {path}: {exc}") from None
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path} is not valid JSON: {exc}") from None
        return cls.from_dict(data)
