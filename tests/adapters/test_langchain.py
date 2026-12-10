from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar

import pytest

pytest.importorskip("langgraph")
pytest.importorskip("langchain")

from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from tool_rbac import DEFAULT_DENY_MESSAGE, ToolGuard
from tool_rbac.adapters.langchain import ToolRBACMiddleware, tool_name
from tool_rbac.adapters.langgraph import tool_node_kwargs

POLICY: dict[str, Any] = {"version": 1, "roles": {"viewer": {"allow": ["get_*"]}, "admin": {"allow": ["*"]}}}
RAN: list[str] = []


@tool
def get_user(uid: str) -> str:
    """Look up a user."""
    RAN.append("get_user")
    return f"user {uid}"


@tool
def delete_user(uid: str) -> str:
    """Delete a user."""
    RAN.append("delete_user")
    return f"deleted {uid}"


TOOLS = [get_user, delete_user]
CALLS = AIMessage(
    content="",
    tool_calls=[
        {"name": "get_user", "args": {"uid": "1"}, "id": "c1"},
        {"name": "delete_user", "args": {"uid": "1"}, "id": "c2"},
    ],
)


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def graph(**kwargs: Any) -> Any:
    builder = StateGraph(MessagesState)
    builder.add_node("tools", ToolNode(TOOLS, **kwargs))
    builder.add_edge(START, "tools")
    builder.add_edge("tools", END)
    return builder.compile()


def results(state: dict[str, Any]) -> list[tuple[str | None, str]]:
    return [(m.name, m.status) for m in state["messages"] if isinstance(m, ToolMessage)]


def test_tool_node_uses_active_context() -> None:
    guard = ToolGuard.from_dict(POLICY, lambda roles: roles)
    app = graph(**tool_node_kwargs(guard))
    with guard.context(["viewer"]):
        state = app.invoke({"messages": [CALLS]})
    assert results(state) == [("get_user", "success"), ("delete_user", "error")]
    assert RAN == ["get_user"]
    denied = [m for m in state["messages"] if isinstance(m, ToolMessage) and m.status == "error"]
    assert denied[0].content == DEFAULT_DENY_MESSAGE
    assert denied[0].tool_call_id == "c2"


def test_tool_node_without_context_denies_everything() -> None:
    app = graph(**tool_node_kwargs(ToolGuard.from_dict(POLICY, lambda roles: roles)))
    assert results(app.invoke({"messages": [CALLS]})) == [("get_user", "error"), ("delete_user", "error")]
    assert RAN == []


async def test_tool_node_async() -> None:
    guard = ToolGuard.from_dict(POLICY, lambda roles: roles)
    app = graph(**tool_node_kwargs(guard))
    async with guard.acontext(["admin"]):
        state = await app.ainvoke({"messages": [CALLS]})
    assert results(state) == [("get_user", "success"), ("delete_user", "success")]
    async with guard.acontext(["viewer"]):
        state = await app.ainvoke({"messages": [CALLS]})
    assert results(state)[1] == ("delete_user", "error")


@dataclass
class Caller:
    roles: list[str]


class FakeModel(GenericFakeChatModel):
    bound: ClassVar[list[list[str]]] = []

    def bind_tools(self, tools: Any, **_: Any) -> Any:
        FakeModel.bound.append([str(tool_name(t)) for t in tools])
        return self


def agent(**middleware_kwargs: Any) -> Any:
    FakeModel.bound = []
    guard = ToolGuard.from_dict(POLICY, lambda caller: caller.roles)
    model = FakeModel(messages=iter([CALLS, AIMessage(content="done")]))
    return create_agent(
        model,
        tools=TOOLS,
        middleware=[ToolRBACMiddleware(guard, **middleware_kwargs)],
        context_schema=Caller,
    ), guard


def test_agent_middleware_filters_model_tools_and_guards_calls() -> None:
    app, _ = agent(context_from=lambda runtime: runtime.context)
    state = app.invoke({"messages": [HumanMessage("hi")]}, context=Caller(roles=["viewer"]))
    assert FakeModel.bound[0] == ["get_user"]
    assert results(state) == [("get_user", "success"), ("delete_user", "error")]
    assert RAN == ["get_user"]


async def test_agent_middleware_async_with_active_context() -> None:
    app, guard = agent()
    async with guard.acontext(Caller(roles=["admin"])):
        state = await app.ainvoke({"messages": [HumanMessage("hi")]}, context=Caller(roles=[]))
    assert FakeModel.bound[0] == ["get_user", "delete_user"]
    assert results(state) == [("get_user", "success"), ("delete_user", "success")]


async def test_agent_middleware_async_with_context_from() -> None:
    app, _ = agent(context_from=lambda runtime: runtime.context)
    state = await app.ainvoke({"messages": [HumanMessage("hi")]}, context=Caller(roles=["viewer"]))
    assert FakeModel.bound[0] == ["get_user"]
    assert results(state)[1] == ("delete_user", "error")


def test_agent_middleware_sync_with_active_context() -> None:
    app, guard = agent()
    with guard.context(Caller(roles=["viewer"])):
        state = app.invoke({"messages": [HumanMessage("hi")]}, context=Caller(roles=[]))
    assert results(state) == [("get_user", "success"), ("delete_user", "error")]


def test_tool_name_for_provider_dicts() -> None:
    assert tool_name({"name": "web_search"}) == "web_search"
    assert tool_name({"type": "function", "function": {"name": "f"}}) == "f"
    assert tool_name({"type": "web_search_preview"}) is None
    assert tool_name(get_user) == "get_user"


def test_middleware_requires_guard() -> None:
    with pytest.raises(TypeError):
        ToolRBACMiddleware(object())  # type: ignore[arg-type]
    guard = ToolGuard.from_dict(POLICY, lambda c: c)
    assert ToolRBACMiddleware(guard).name == "ToolRBACMiddleware"
