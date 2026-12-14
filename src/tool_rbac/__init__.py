"""tool-rbac: zero-dependency, role-based permissions for AI agent tool calls.

Quick start::

    from tool_rbac import ToolGuard

    guard = ToolGuard.from_file("tool-rbac.toml", resolve_roles=lambda ctx: ctx["user"].roles)

    @guard.protect
    def query_db(sql: str) -> list[dict]: ...

    with guard.context({"user": current_user}):
        tools = guard.filter(all_tools)  # what the model may see
        ...                              # query_db() re-checks before it runs
"""

import logging

from tool_rbac._version import __version__
from tool_rbac.config import load_policy, parse_policy
from tool_rbac.decision import Decision, Reason
from tool_rbac.errors import ConfigError, ToolDenied, ToolRBACError
from tool_rbac.gate import RBACGate
from tool_rbac.guard import DEFAULT_DENY_MESSAGE, ToolGuard
from tool_rbac.policy import Policy

logging.getLogger("tool_rbac").addHandler(logging.NullHandler())

__all__ = [
    "DEFAULT_DENY_MESSAGE",
    "ConfigError",
    "Decision",
    "Policy",
    "RBACGate",
    "Reason",
    "ToolDenied",
    "ToolGuard",
    "ToolRBACError",
    "__version__",
    "load_policy",
    "parse_policy",
]
