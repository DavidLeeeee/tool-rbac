"""FastMCP server middleware.

Filters ``tools/list`` and checks every ``tools/call`` before the tool runs::

    from fastmcp import FastMCP
    from tool_rbac import ToolGuard
    from tool_rbac.adapters.fastmcp import ToolRBACMiddleware

    # By default the resolver receives the request's AccessToken (or None).
    guard = ToolGuard.from_file(
        "tool-rbac.toml",
        resolve_roles=lambda token: token.claims.get("roles") if token else None,
    )
    mcp = FastMCP("my-server")
    mcp.add_middleware(ToolRBACMiddleware(guard))

The tool body runs inside ``guard.acontext(...)``, so functions decorated with
``@guard.protect`` inside it see the same caller.

Without authentication (e.g. stdio) the token is ``None``: every tool is
denied unless your resolver returns a role for that case.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Sequence
from typing import Any

try:
    from fastmcp.exceptions import ToolError
    from fastmcp.server.dependencies import get_access_token
    from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
except ImportError as exc:  # pragma: no cover - exercised only without fastmcp
    raise ImportError(
        "tool_rbac.adapters.fastmcp requires FastMCP: pip install 'tool-rbac[fastmcp]'"
    ) from exc

from tool_rbac.guard import ToolGuard

__all__ = ["ToolRBACMiddleware"]


def _access_token(_: MiddlewareContext[Any]) -> Any:
    return get_access_token()


class ToolRBACMiddleware(Middleware):
    """FastMCP middleware enforcing a :class:`~tool_rbac.ToolGuard`.

    Args:
        guard: The guard to enforce.
        context_from: Builds the object passed to the guard's resolver from
            the middleware context. Defaults to the request's access token.
            May be async.
    """

    def __init__(
        self,
        guard: ToolGuard,
        *,
        context_from: Callable[[MiddlewareContext[Any]], Any] | None = None,
    ) -> None:
        if not isinstance(guard, ToolGuard):
            raise TypeError("guard must be a tool_rbac.ToolGuard")
        self._guard = guard
        self._context_from = context_from if context_from is not None else _access_token

    async def _caller(self, context: MiddlewareContext[Any]) -> Any:
        value = self._context_from(context)
        if inspect.isawaitable(value):
            value = await value
        return value

    async def on_list_tools(
        self,
        context: MiddlewareContext[Any],
        call_next: CallNext[Any, Sequence[Any]],
    ) -> Sequence[Any]:
        tools = await call_next(context)
        async with self._guard.acontext(await self._caller(context)):
            return self._guard.filter(tools)

    async def on_call_tool(
        self,
        context: MiddlewareContext[Any],
        call_next: CallNext[Any, Any],
    ) -> Any:
        name = await self._canonical_name(context)
        async with self._guard.acontext(await self._caller(context)):
            if not self._guard.check(name).allowed:
                raise ToolError(self._guard.deny_message)
            return await call_next(context)

    @staticmethod
    async def _canonical_name(context: MiddlewareContext[Any]) -> str:
        """The registered tool's name, so alternative addresses cannot dodge a rule.

        FastMCP may address a tool by another name (e.g. a hashed backend
        name). When the server can resolve it, the resolved tool's name is
        checked; otherwise the requested name is checked as-is.
        """
        requested: str = context.message.name
        fastmcp_context = context.fastmcp_context
        if fastmcp_context is None:
            return requested
        server = fastmcp_context.fastmcp
        tool: Any = None
        try:
            tool = await server.get_tool(requested)
            if tool is None:
                from fastmcp.server.providers.addressing import parse_hashed_backend_name

                hashed = parse_hashed_backend_name(requested)
                if hashed is not None:
                    tool = await server.get_tool_by_hash(*hashed)
        except Exception:
            tool = None
        name = getattr(tool, "name", None)
        return name if isinstance(name, str) else requested
