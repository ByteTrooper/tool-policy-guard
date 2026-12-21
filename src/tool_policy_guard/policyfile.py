"""Load a policy JSON file into a Guard."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Optional

from .guard import Guard, RateLimit
from .policy import Policy


def rate_limit_from(data: Any) -> Optional[RateLimit]:
    """Read the optional rate_limit block of a policy file."""
    spec = data.get("rate_limit")
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError("rate_limit must be an object")
    unknown = sorted(set(spec) - {"max_calls", "window_s"})
    if unknown:
        raise ValueError(f"rate_limit: unknown key(s): {', '.join(unknown)}")
    try:
        return RateLimit(max_calls=int(spec["max_calls"]), window_s=float(spec["window_s"]))
    except KeyError as exc:
        raise ValueError(f"rate_limit needs {exc.args[0]!r}") from None
    except (TypeError, ValueError) as exc:
        raise ValueError(f"rate_limit: {exc}") from None


def guard_from_dict(data: Any, clock: Callable[[], float] = time.monotonic) -> Guard:
    """Build a Guard from the JSON shape a policy file holds."""
    policy = Policy.from_dict(data)
    return Guard(policy, rate_limit=rate_limit_from(data), clock=clock)


def load_guard(path: str | Path, clock: Callable[[], float] = time.monotonic) -> Guard:
    """Read a policy file and return a Guard ready to check calls."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"could not read {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}") from None
    return guard_from_dict(data, clock=clock)
