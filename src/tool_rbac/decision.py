"""The result of a permission check."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

__all__ = ["Decision", "Reason"]


class Reason(StrEnum):
    """Why a decision came out the way it did.

    The values are stable strings, safe to use as log fields and metric labels.
    """

    ALLOWED = "allowed"
    """An ``allow`` pattern of one of the caller's roles matched the tool."""

    DENIED_BY_RULE = "denied_by_rule"
    """A ``deny`` pattern of one of the caller's roles matched the tool."""

    NO_RULE = "no_rule"
    """The caller has roles, but none of them allows the tool."""

    NO_ROLE = "no_role"
    """No role known to the policy: no context, no roles, or only unknown roles."""

    RESOLVER_ERROR = "resolver_error"
    """The application's role resolver raised or returned an invalid value."""

    INVALID_TOOL = "invalid_tool"
    """The tool name is not a string, is too long, or has disallowed characters."""


@dataclass(frozen=True, slots=True)
class Decision:
    """An immutable record of one permission check."""

    allowed: bool
    """``True`` only when the tool may run."""

    tool: str
    """The tool name that was checked (``"<invalid>"`` if it was not a string)."""

    roles: tuple[str, ...]
    """The caller's roles that the policy knows, sorted."""

    reason: Reason
    """Why the decision came out this way."""

    matched: str | None = None
    """The rule that decided it, e.g. ``"analyst.allow: query_db"``."""
