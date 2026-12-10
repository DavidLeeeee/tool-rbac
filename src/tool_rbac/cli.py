"""Command line: ``tool-rbac validate`` and ``tool-rbac explain``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from tool_rbac._version import __version__
from tool_rbac.config import load_policy
from tool_rbac.errors import ConfigError

__all__ = ["main"]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tool-rbac",
        description="Validate and inspect tool-rbac policy files.",
    )
    parser.add_argument("--version", action="version", version=f"tool-rbac {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="check a policy file (exit 1 if invalid)")
    validate.add_argument("path", help="policy file (.toml or .json)")
    validate.add_argument("--strict", action="store_true", help="treat warnings as errors")

    explain = sub.add_parser("explain", help="show what a set of roles may call")
    explain.add_argument("path", help="policy file (.toml or .json)")
    explain.add_argument("--role", action="append", required=True, help="role name (repeatable)")
    explain.add_argument("--tool", action="append", help="check specific tool names (repeatable)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        policy = load_policy(args.path)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.command == "validate":
        warnings = list(policy.warnings)
        if args.strict and policy.tools is None:
            warnings.append(
                "no 'tools' list: any tool name matching an allow pattern is allowed; "
                "declare 'tools' so undeclared tools are always denied"
            )
        for warning in warnings:
            print(f"warning: {warning}", file=sys.stderr)
        tools = "no tools list" if policy.tools is None else f"{len(policy.tools)} tools"
        if args.strict and warnings:
            print(f"failed: {len(warnings)} warning(s) in --strict mode", file=sys.stderr)
            return 1
        print(f"ok: {len(policy.role_names)} roles, {tools}")
        return 0

    roles: list[str] = args.role
    unknown = [r for r in roles if r not in policy.role_names]
    if unknown:
        print(f"warning: roles not in the policy are ignored: {unknown}", file=sys.stderr)

    if args.tool:
        for tool in args.tool:
            decision = policy.decide(roles, tool)
            verdict = "ALLOW" if decision.allowed else "DENY "
            detail = decision.matched or decision.reason.value
            print(f"{verdict} {decision.tool}  ({detail})")
        return 0

    if policy.tools is not None:
        allowed = policy.allowed_tools(roles)
        print(f"roles {sorted(set(roles))} may call {len(allowed)} of {len(policy.tools)} tools:")
        for tool in allowed:
            print(f"  {tool}")
        return 0

    for role in policy.known_roles(roles):
        rules = policy.rules(role)
        print(f"{role}:")
        print(f"  allow: {list(rules.allow_patterns)}")
        print(f"  deny:  {list(rules.deny_patterns)}")
    print("(add a 'tools' list to the policy to see the exact allowed tools)")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
