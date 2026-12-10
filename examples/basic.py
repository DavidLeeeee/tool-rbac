"""Framework-free example. Run: python examples/basic.py"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from tool_rbac import Decision, ToolDenied, ToolGuard


@dataclass
class User:
    name: str
    roles: list[str]


def audit(decision: Decision) -> None:
    verdict = "allow" if decision.allowed else "deny "
    print(f"  [audit] {verdict} {decision.tool:<14} {decision.matched or decision.reason.value}")


guard = ToolGuard.from_file(
    Path(__file__).with_name("tool-rbac.toml"),
    resolve_roles=lambda user: user.roles,
    on_decision=audit,
)


@guard.protect
def query_db(sql: str) -> str:
    return f"rows for {sql!r}"


@guard.protect
def delete_user(user_id: str) -> str:
    return f"deleted {user_id}"


ALL_TOOLS = [query_db, delete_user]

for user in [User("alice", ["analyst"]), User("bob", ["viewer"])]:
    print(f"{user.name} {user.roles}")
    with guard.context(user):
        visible = [tool.__name__ for tool in guard.filter(ALL_TOOLS)]
        print(f"  model sees: {visible}")
        # Simulate a model (or a prompt injection) calling a tool it was never shown.
        for tool, arg in [(query_db, "select 1"), (delete_user, "u42")]:
            try:
                print(f"  {tool.__name__} -> {tool(arg)}")
            except ToolDenied as exc:
                print(f"  {tool.__name__} -> blocked ({exc.decision.reason.value})")
