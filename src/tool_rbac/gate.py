"""RBACGate: tool-rbac as a gate for tooljigi (Tool Call Decision Spec v1). No tooljigi import."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Mapping
from typing import Any

from tool_rbac.config import load_policy
from tool_rbac.decision import Decision
from tool_rbac.errors import ConfigError
from tool_rbac.guard import normalize_roles
from tool_rbac.policy import Policy

__all__ = ["RBACGate"]

logger = logging.getLogger("tool_rbac")
_SECTION_KEYS = frozenset({"policy", "version", "tools", "roles"})


class RBACGate:
    """Role-based permissions as a tooljigi gate.

    Pass it to ``Jigi(gates=[RBACGate])`` and write the policy in tooljigi.toml::

        [rbac]
        tools = ["search_docs", "get_user", "delete_user"]   # optional, like in tool-rbac.toml

        [rbac.roles.viewer]
        allow = ["search_docs", "get_*"]

    or point at an existing policy file: ``[rbac] policy = "tool-rbac.toml"``.

    The caller's roles come from tooljigi's principal (``ctx.principal.roles``). The gate
    allows what the policy allows and denies everything else, so it is the permission
    authority of the chain; other gates can only narrow it further.
    """

    name = "rbac"
    config_section = "rbac"

    def __init__(
        self,
        policy: Policy | str | os.PathLike[str],
        *,
        on_decision: Callable[[Decision], object] | None = None,
    ) -> None:
        if on_decision is not None and not callable(on_decision):
            raise TypeError("on_decision must be callable")
        self.policy = policy if isinstance(policy, Policy) else load_policy(policy)
        self._on_decision = on_decision

    @classmethod
    def from_config(cls, section: Mapping[str, Any]) -> RBACGate:
        """Build from the ``[rbac]`` section of tooljigi.toml."""
        unknown = sorted(set(section) - _SECTION_KEYS)
        if unknown:
            raise ConfigError(f"unknown key(s) {unknown}; known: {sorted(_SECTION_KEYS)}", where="rbac")
        if "policy" in section:
            if len(section) > 1:
                raise ConfigError('use either policy = "file" or inline roles, not both', where="rbac")
            path = section["policy"]
            if not isinstance(path, str) or not path:
                raise ConfigError("must be the path of a tool-rbac policy file", where="rbac.policy")
            return cls(path)
        data = {"version": 1, **section}
        return cls(Policy.from_dict(data))

    def check(self, ctx: Any) -> dict[str, str]:
        """Gate contract: ``allow`` when a role allows the tool, ``deny`` otherwise."""
        principal = getattr(ctx, "principal", None)
        try:
            # The same rules as ToolGuard: a string, or a list/tuple/set of strings. A mapping or a
            # list holding other values is refused rather than read loosely ({"admin": 0} is no role).
            known = normalize_roles(getattr(principal, "roles", None))
        except (TypeError, ValueError) as exc:
            logger.warning("tool_rbac: cannot read the caller's roles (%s); denying", exc)
            return {"verdict": "deny", "reason": "invalid_roles"}
        decision = self.policy.decide(known, getattr(ctx, "tool", None))
        if self._on_decision is not None:
            try:
                self._on_decision(decision)
            except Exception:
                logger.exception("tool_rbac: on_decision hook failed; the decision is unchanged")
        reason = str(decision.reason)
        if decision.matched is not None:
            reason = f"{reason} ({decision.matched})"
        return {"verdict": "allow" if decision.allowed else "deny", "reason": reason}

    def __repr__(self) -> str:
        return f"RBACGate({self.policy!r})"
