"""Exceptions raised by tool-rbac."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tool_rbac.decision import Decision

__all__ = ["ConfigError", "ToolDenied", "ToolRBACError"]


class ToolRBACError(Exception):
    """Base class for every error raised by tool-rbac."""


class ConfigError(ToolRBACError, ValueError):
    """The policy configuration is invalid.

    Raised at load time, so a broken policy stops the application from
    starting instead of silently allowing or denying the wrong tools.
    """

    def __init__(self, message: str, *, where: str | None = None) -> None:
        self.where = where
        super().__init__(f"{where}: {message}" if where else message)


class ToolDenied(ToolRBACError, PermissionError):
    """A protected tool was called without permission.

    The full :class:`~tool_rbac.Decision` is attached for logging. Do not
    forward ``str(exc)`` to the model or end user: it names the reason.
    """

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        super().__init__(f"tool {decision.tool!r} denied ({decision.reason.value})")
