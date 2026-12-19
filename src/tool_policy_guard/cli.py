"""Command line: run the demo policy against a fixed list of calls."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .demo import run_demo


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tool-policy-guard",
        description="Declarative allow/deny policy for agent tool calls.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="check the demo calls against the demo policy")
    demo.add_argument(
        "--rate-limit-calls",
        type=int,
        default=2,
        help="calls allowed per session inside the window",
    )
    demo.add_argument("--window-s", type=float, default=60.0)
    demo.add_argument("--json", action="store_true")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command != "demo":
        print(f"unknown command: {args.command}", file=sys.stderr)
        return 2

    try:
        report = run_demo(rate_limit_calls=args.rate_limit_calls, window_s=args.window_s)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    limit = report["rate_limit"]
    print(
        f"rate limit: {limit['max_calls']} calls per {limit['window_s']:.0f}s per session"
    )
    for result in report["calls"]:
        verdict = "ALLOW" if result["allowed"] else "DENY "
        line = f"{verdict} {result['tool']:<16}"
        if not result["allowed"]:
            line += f" - {result['reason']}"
        print(line)
    summary = report["summary"]
    print(
        f"checked: {summary['checked']}  allowed: {summary['allowed']}  "
        f"denied: {summary['denied']}"
    )
    print(f"audit records: {len(report['audit'])} (in memory, bounded by audit_limit)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
