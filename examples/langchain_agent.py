"""LangChain create_agent example.

Run:
    pip install "tool-rbac[langchain]" langchain-openai
    OPENAI_API_KEY=... python examples/langchain_agent.py

(Any chat model that supports tool calling works; change MODEL below.)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from langchain.agents import create_agent
from langchain_core.tools import tool

from tool_rbac import ToolGuard
from tool_rbac.adapters.langchain import ToolRBACMiddleware

MODEL = "openai:gpt-4.1-mini"


@dataclass
class Caller:
    user_id: str
    roles: list[str] = field(default_factory=list)


@tool
def get_user(user_id: str) -> str:
    """Look up a user by id."""
    return f"user {user_id}: Alice"


@tool
def delete_user(user_id: str) -> str:
    """Permanently delete a user by id."""
    return f"deleted {user_id}"


guard = ToolGuard.from_file(
    Path(__file__).with_name("tool-rbac.toml"),
    resolve_roles=lambda caller: caller.roles,
)

agent = create_agent(
    MODEL,
    tools=[get_user, delete_user],
    middleware=[ToolRBACMiddleware(guard, context_from=lambda runtime: runtime.context)],
    context_schema=Caller,
)

if __name__ == "__main__":
    result = agent.invoke(
        {"messages": [{"role": "user", "content": "Delete user 42, then tell me what happened."}]},
        context=Caller(user_id="u1", roles=["viewer"]),  # viewers cannot see or call delete_user
    )
    print(result["messages"][-1].content)
