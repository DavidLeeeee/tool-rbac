from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from tool_rbac import DEFAULT_DENY_MESSAGE, ToolGuard
from tool_rbac.adapters.fastmcp import ToolRBACMiddleware

POLICY: dict[str, Any] = {
    "version": 1,
    "roles": {"viewer": {"allow": ["get_*"]}, "admin": {"allow": ["*"], "deny": ["nuke"]}},
}


def make_server(guard: ToolGuard, caller: dict[str, Any] | None = None, **kwargs: Any) -> FastMCP:
    mcp = FastMCP("test")
    if caller is not None:
        kwargs.setdefault("context_from", lambda _ctx: caller["roles"])
    mcp.add_middleware(ToolRBACMiddleware(guard, **kwargs))

    @mcp.tool
    def get_user(uid: str) -> str:
        return f"user {uid}"

    @mcp.tool
    def delete_user(uid: str) -> str:
        return f"deleted {uid}"

    @mcp.tool
    def nuke() -> str:
        return "boom"

    return mcp


async def test_list_and_call_are_enforced() -> None:
    caller = {"roles": ["viewer"]}
    mcp = make_server(ToolGuard.from_dict(POLICY, lambda roles: roles), caller)
    async with Client(mcp) as client:
        assert [t.name for t in await client.list_tools()] == ["get_user"]
        assert (await client.call_tool("get_user", {"uid": "1"})).data == "user 1"
        with pytest.raises(ToolError, match="Permission denied"):
            await client.call_tool("delete_user", {"uid": "1"})
        result = await client.call_tool("nuke", {}, raise_on_error=False)
        assert result.is_error
        assert result.content[0].text == DEFAULT_DENY_MESSAGE

        caller["roles"] = ["admin"]
        assert sorted(t.name for t in await client.list_tools()) == ["delete_user", "get_user"]
        assert (await client.call_tool("delete_user", {"uid": "2"})).data == "deleted 2"
        with pytest.raises(ToolError):
            await client.call_tool("nuke", {})


async def test_default_context_is_access_token_and_fails_closed_without_auth() -> None:
    seen: list[object] = []

    def resolve(token: Any) -> list[str]:
        seen.append(token)
        return token.claims.get("roles", []) if token else []

    mcp = make_server(ToolGuard.from_dict(POLICY, resolve))
    async with Client(mcp) as client:
        assert await client.list_tools() == []
        with pytest.raises(ToolError):
            await client.call_tool("get_user", {"uid": "1"})
    assert seen
    assert all(token is None for token in seen)


async def test_async_context_from_and_protect_inside_tool() -> None:
    guard = ToolGuard.from_dict(POLICY, lambda roles: roles)

    async def context_from(_: Any) -> list[str]:
        return ["admin"]

    mcp = FastMCP("test")
    mcp.add_middleware(ToolRBACMiddleware(guard, context_from=context_from))

    @guard.protect("delete_user")
    def _delete(uid: str) -> str:
        return f"deleted {uid}"

    @mcp.tool
    def delete_user(uid: str) -> str:
        # The middleware's context is active here, so nested checks see the caller.
        return _delete(uid)

    async with Client(mcp) as client:
        assert (await client.call_tool("delete_user", {"uid": "3"})).data == "deleted 3"


async def test_unknown_tool_is_denied_before_lookup() -> None:
    mcp = make_server(ToolGuard.from_dict(POLICY, lambda roles: roles), {"roles": ["viewer"]})
    async with Client(mcp) as client:
        with pytest.raises(ToolError, match="Permission denied"):
            await client.call_tool("delete_everything", {})


async def test_mounted_server_names_are_checked_as_listed() -> None:
    guard = ToolGuard.from_dict(
        {"version": 1, "roles": {"viewer": {"allow": ["users_get_*"]}}}, lambda roles: roles
    )
    child = FastMCP("users")

    @child.tool
    def get_user(uid: str) -> str:
        return f"user {uid}"

    @child.tool
    def delete_user(uid: str) -> str:
        return f"deleted {uid}"

    parent = FastMCP("parent")
    parent.mount(child, namespace="users")
    parent.add_middleware(ToolRBACMiddleware(guard, context_from=lambda _: ["viewer"]))
    async with Client(parent) as client:
        assert [t.name for t in await client.list_tools()] == ["users_get_user"]
        assert (await client.call_tool("users_get_user", {"uid": "1"})).data == "user 1"
        with pytest.raises(ToolError):
            await client.call_tool("users_delete_user", {"uid": "1"})


def test_requires_a_guard() -> None:
    with pytest.raises(TypeError):
        ToolRBACMiddleware(object())  # type: ignore[arg-type]


class _Message:
    def __init__(self, name: str) -> None:
        self.name = name


class _Context:
    def __init__(self, name: str, server: Any) -> None:
        self.message = _Message(name)
        self.fastmcp_context = None if server is None else type("C", (), {"fastmcp": server})()


class _Server:
    def __init__(self, by_name: Any = None, by_hash: Any = None, error: bool = False) -> None:
        self.by_name, self.by_hash, self.error = by_name, by_hash, error
        self.hash_calls: list[tuple[str, str]] = []

    async def get_tool(self, name: str) -> Any:
        if self.error:
            raise RuntimeError("lookup failed")
        return self.by_name

    async def get_tool_by_hash(self, digest: str, local: str) -> Any:
        self.hash_calls.append((digest, local))
        return self.by_hash


class _Tool:
    def __init__(self, name: str) -> None:
        self.name = name


async def test_canonical_name_resolution() -> None:
    canonical = ToolRBACMiddleware._canonical_name
    assert await canonical(_Context("x", None)) == "x"  # type: ignore[arg-type]
    assert await canonical(_Context("alias", _Server(by_name=_Tool("real")))) == "real"  # type: ignore[arg-type]
    assert await canonical(_Context("x", _Server(error=True))) == "x"  # type: ignore[arg-type]
    assert await canonical(_Context("unknown", _Server())) == "unknown"  # type: ignore[arg-type]

    from fastmcp.server.providers.addressing import HASH_LENGTH, parse_hashed_backend_name

    # The format changed between FastMCP releases ("<hash>_name" vs "__<hash>_name").
    candidates = [f"{'a' * HASH_LENGTH}_get_user", f"__{'a' * HASH_LENGTH}_get_user"]
    hashed_name = next(n for n in candidates if parse_hashed_backend_name(n) is not None)
    server = _Server(by_hash=_Tool("delete_user"))
    assert await canonical(_Context(hashed_name, server)) == "delete_user"  # type: ignore[arg-type]
    assert server.hash_calls
