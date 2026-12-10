"""LangGraph ``ToolNode`` interceptors.

Checks each tool call before it runs. A denied call becomes an error
``ToolMessage`` the model can read; the tool body never runs::

    from langgraph.prebuilt import ToolNode
    from tool_rbac.adapters.langgraph import tool_node_kwargs

    node = ToolNode(tools, **tool_node_kwargs(guard))

    with guard.context(current_user):       # caller for this run
        model = llm.bind_tools(guard.filter(tools))
        graph.invoke(...)

Or resolve the caller per call from LangGraph's runtime context::

    ToolNode(tools, **tool_node_kwargs(guard, context_from=lambda runtime: runtime.context))
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

try:
    from langchain_core.messages import ToolMessage
    from langgraph.prebuilt.tool_node import ToolCallRequest
except ImportError as exc:  # pragma: no cover - exercised only without langgraph
    raise ImportError(
        "tool_rbac.adapters.langgraph requires LangGraph: pip install 'tool-rbac[langgraph]'"
    ) from exc

from tool_rbac.guard import ToolGuard

__all__ = ["awrap_tool_call", "tool_node_kwargs", "wrap_tool_call"]

ContextFrom = Callable[[Any], Any]


def _denied(guard: ToolGuard, request: ToolCallRequest) -> ToolMessage:
    call = request.tool_call
    return ToolMessage(
        content=guard.deny_message,
        tool_call_id=call.get("id") or "",
        name=call.get("name"),
        status="error",
    )


def _tool_name(request: ToolCallRequest) -> object:
    return request.tool_call.get("name")


def wrap_tool_call(
    guard: ToolGuard, *, context_from: ContextFrom | None = None
) -> Callable[[ToolCallRequest, Callable[[ToolCallRequest], Any]], Any]:
    """Build a sync ``wrap_tool_call`` interceptor for ``ToolNode``.

    Args:
        guard: The guard to enforce.
        context_from: Called with the request's ``runtime`` to get the caller
            for the guard's resolver. If omitted, the active
            ``guard.context(...)`` is used.
    """

    def interceptor(request: ToolCallRequest, execute: Callable[[ToolCallRequest], Any]) -> Any:
        if context_from is None:
            if not guard.check(_tool_name(request)).allowed:
                return _denied(guard, request)
            return execute(request)
        with guard.context(context_from(request.runtime)):
            if not guard.check(_tool_name(request)).allowed:
                return _denied(guard, request)
            return execute(request)

    return interceptor


def awrap_tool_call(
    guard: ToolGuard, *, context_from: ContextFrom | None = None
) -> Callable[[ToolCallRequest, Callable[[ToolCallRequest], Awaitable[Any]]], Awaitable[Any]]:
    """Async version of :func:`wrap_tool_call`; supports async resolvers."""

    async def interceptor(
        request: ToolCallRequest, execute: Callable[[ToolCallRequest], Awaitable[Any]]
    ) -> Any:
        if context_from is None:
            if not guard.check(_tool_name(request)).allowed:
                return _denied(guard, request)
            return await execute(request)
        async with guard.acontext(context_from(request.runtime)):
            if not guard.check(_tool_name(request)).allowed:
                return _denied(guard, request)
            return await execute(request)

    return interceptor


def tool_node_kwargs(guard: ToolGuard, *, context_from: ContextFrom | None = None) -> dict[str, Any]:
    """``wrap_tool_call`` and ``awrap_tool_call`` together, for ``ToolNode(**...)``."""
    return {
        "wrap_tool_call": wrap_tool_call(guard, context_from=context_from),
        "awrap_tool_call": awrap_tool_call(guard, context_from=context_from),
    }
