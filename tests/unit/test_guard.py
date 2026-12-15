from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Iterable
from typing import Any

import pytest

from tool_rbac import DEFAULT_DENY_MESSAGE, Decision, Policy, Reason, ToolDenied, ToolGuard


def roles_of(ctx: Any) -> Any:
    return ctx["roles"]


# ------------------------------------------------------------------ creation


def test_constructor_validation(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    with pytest.raises(TypeError, match="Policy"):
        ToolGuard(basic, roles_of)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="callable"):
        ToolGuard(policy, "roles")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="on_decision"):
        ToolGuard(policy, roles_of, on_decision=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="on_deny"):
        ToolGuard(policy, roles_of, on_deny="ignore")  # type: ignore[arg-type]


def test_from_file(tmp_path: Any) -> None:
    path = tmp_path / "p.toml"
    path.write_text('version = 1\n[roles.a]\nallow = ["x"]\n')
    guard = ToolGuard.from_file(path, roles_of)
    assert guard.check("x", roles="a").allowed
    assert "on_deny='raise'" in repr(guard)


# ------------------------------------------------------------------- context


def test_no_context_denies(guard: ToolGuard) -> None:
    d = guard.check("get_user")
    assert not d.allowed
    assert d.reason is Reason.NO_ROLE
    assert guard.current_roles() is None


def test_context_sets_and_restores(guard: ToolGuard) -> None:
    with guard.context({"roles": ["viewer"]}):
        assert guard.current_roles() == ("viewer",)
        assert guard.is_allowed("get_user")
        with guard.context({"roles": "admin"}):
            assert guard.current_roles() == ("admin",)
        assert guard.current_roles() == ("viewer",)
    assert guard.current_roles() is None


def test_contexts_of_two_guards_are_independent(basic: dict[str, Any]) -> None:
    a = ToolGuard.from_dict(basic, roles_of)
    b = ToolGuard.from_dict(basic, roles_of)
    with a.context({"roles": ["viewer"]}):
        assert b.current_roles() is None
        with b.context({"roles": ["admin"]}):
            assert (a.current_roles(), b.current_roles()) == (("viewer",), ("admin",))
        assert b.current_roles() is None
    assert a.current_roles() is None


def test_context_restored_after_exception(guard: ToolGuard) -> None:
    with pytest.raises(RuntimeError), guard.context({"roles": ["admin"]}):
        raise RuntimeError
    assert guard.current_roles() is None


@pytest.mark.parametrize(
    "value",
    [None, [], (), set(), frozenset()],
)
def test_empty_roles_deny(guard: ToolGuard, value: object) -> None:
    with guard.context({"roles": value}):
        assert guard.check("get_user").reason is Reason.NO_ROLE


@pytest.mark.parametrize("value", [("viewer",), {"viewer"}, frozenset({"viewer"}), ["viewer", "ghost"]])
def test_role_containers(guard: ToolGuard, value: object) -> None:
    with guard.context({"roles": value}):
        assert guard.is_allowed("get_user")


def test_unknown_roles_logged(guard: ToolGuard, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="tool_rbac"), guard.context({"roles": ["ghost"]}):
        assert guard.check("get_user").reason is Reason.NO_ROLE
    assert "ghost" in caplog.text


@pytest.mark.parametrize(
    "value",
    [42, {"viewer": True}, ["viewer", 1], [f"r{i}" for i in range(300)], b"viewer"],
)
def test_bad_resolver_output_fails_closed(guard: ToolGuard, value: object) -> None:
    with guard.context({"roles": value}):
        d = guard.check("get_user")
    assert not d.allowed
    assert d.reason is Reason.RESOLVER_ERROR


def test_resolver_exception_fails_closed(basic: dict[str, Any], caplog: pytest.LogCaptureFixture) -> None:
    def boom(_: Any) -> list[str]:
        raise LookupError("db down")

    guard = ToolGuard.from_dict(basic, boom)
    with caplog.at_level(logging.ERROR, logger="tool_rbac"), guard.context(None):
        assert guard.check("get_user").reason is Reason.RESOLVER_ERROR
        assert guard.current_roles() is None
        # An invalid tool name is still reported as such.
        assert guard.check("bad name").reason is Reason.INVALID_TOOL
    assert "role resolver failed" in caplog.text


def test_sync_resolver_returning_awaitable_fails_closed(basic: dict[str, Any]) -> None:
    async def coro() -> list[str]:
        return ["admin"]

    guard = ToolGuard.from_dict(basic, lambda _: coro())
    with guard.context(None):
        assert guard.check("get_user").reason is Reason.RESOLVER_ERROR


def test_async_resolver_requires_acontext(basic: dict[str, Any]) -> None:
    async def resolve(ctx: Any) -> list[str]:
        return list(ctx)

    guard = ToolGuard.from_dict(basic, resolve)
    with pytest.raises(TypeError, match="acontext"), guard.context(["admin"]):
        pass  # pragma: no cover
    with pytest.raises(TypeError, match="acontext"):
        guard.check("get_user", ctx=["admin"])


async def test_acontext_with_async_resolver(basic: dict[str, Any]) -> None:
    async def resolve(ctx: Any) -> list[str]:
        await asyncio.sleep(0)
        return list(ctx)

    guard = ToolGuard.from_dict(basic, resolve)
    async with guard.acontext(["viewer"]):
        assert guard.is_allowed("get_user")
        assert not guard.is_allowed("query_db")
    assert guard.current_roles() is None


async def test_acontext_with_sync_resolver_and_async_callable_object(basic: dict[str, Any]) -> None:
    class Resolver:
        async def __call__(self, ctx: Any) -> str:
            return str(ctx)

    guard = ToolGuard.from_dict(basic, Resolver())
    async with guard.acontext("admin"):
        assert guard.is_allowed("query_db")
    sync_guard = ToolGuard.from_dict(basic, roles_of)
    async with sync_guard.acontext({"roles": "viewer"}):
        assert sync_guard.is_allowed("get_user")


async def test_acontext_resolver_error(basic: dict[str, Any]) -> None:
    async def resolve(_: Any) -> list[str]:
        raise RuntimeError

    guard = ToolGuard.from_dict(basic, resolve)
    async with guard.acontext(None):
        assert guard.check("get_user").reason is Reason.RESOLVER_ERROR


async def test_asyncio_tasks_are_isolated(guard: ToolGuard) -> None:
    results: dict[str, bool] = {}

    async def worker(role: str) -> None:
        async with guard.acontext({"roles": [role]}):
            await asyncio.sleep(0.01)
            results[role] = guard.is_allowed("query_db")

    await asyncio.gather(*(worker(r) for r in ["viewer", "analyst"] * 50))
    assert results == {"viewer": False, "analyst": True}


def test_threads_are_isolated(guard: ToolGuard) -> None:
    errors: list[str] = []
    barrier = threading.Barrier(20)

    def worker(role: str, expect: bool) -> None:
        with guard.context({"roles": [role]}):
            barrier.wait()
            if guard.is_allowed("query_db") is not expect:
                errors.append(role)

    with guard.context({"roles": ["admin"]}):
        threads = [
            threading.Thread(target=worker, args=(r, r == "analyst")) for r in ["viewer", "analyst"] * 10
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert errors == []


def test_two_guards_do_not_share_context(basic: dict[str, Any]) -> None:
    a = ToolGuard.from_dict(basic, roles_of)
    b = ToolGuard.from_dict(basic, roles_of)
    with a.context({"roles": ["admin"]}):
        assert a.is_allowed("query_db")
        assert not b.is_allowed("query_db")


# --------------------------------------------------------------------- check


def test_check_with_explicit_roles_and_ctx(guard: ToolGuard) -> None:
    assert guard.check("query_db", roles=["analyst"]).allowed
    assert guard.check("query_db", ctx={"roles": ["analyst"]}).allowed
    with pytest.raises(TypeError, match="not both"):
        guard.check("query_db", ctx={}, roles=["a"])
    with pytest.raises(TypeError):
        guard.check("query_db", roles=[1])  # type: ignore[list-item]


def test_on_decision_receives_everything(basic: dict[str, Any]) -> None:
    seen: list[Decision] = []
    guard = ToolGuard.from_dict(basic, roles_of, on_decision=seen.append)
    with guard.context({"roles": ["viewer"]}):
        guard.check("get_user")
        guard.filter(["query_db", "search_docs"])
    assert [(d.tool, d.allowed) for d in seen] == [
        ("get_user", True),
        ("query_db", False),
        ("search_docs", True),
    ]


def test_on_decision_failure_does_not_change_result(
    basic: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    def hook(_: Decision) -> None:
        raise RuntimeError("audit sink down")

    guard = ToolGuard.from_dict(basic, roles_of, on_decision=hook)
    with caplog.at_level(logging.ERROR, logger="tool_rbac"):
        assert guard.check("get_user", roles="viewer").allowed
        assert not guard.check("query_db", roles="viewer").allowed
    assert "on_decision hook raised" in caplog.text


# -------------------------------------------------------------------- filter


class NamedTool:
    def __init__(self, name: str) -> None:
        self.name = name


def get_user() -> None: ...


def test_filter_name_sources(guard: ToolGuard) -> None:
    tools: list[Any] = ["search_docs", NamedTool("query_db"), get_user, object(), NamedTool("bad name")]
    with guard.context({"roles": ["analyst"]}):
        kept = guard.filter(tools)
    assert kept == tools[:3]


def test_filter_uses_protect_name(guard: ToolGuard) -> None:
    @guard.protect("query_db")
    def run_sql() -> str:
        return "ran"

    @guard.protect("drop_database")
    def get_stats() -> str:  # function name would be allowed by "get_*"; the protect name is not
        return "dropped"

    with guard.context({"roles": ["analyst"]}):
        assert guard.filter([run_sql, get_stats]) == [run_sql]
        assert run_sql() == "ran"
        with pytest.raises(ToolDenied):
            get_stats()


def test_filter_drops_undeclared_tools(guard: ToolGuard) -> None:
    assert guard.filter(["query_db", "secret_tool"], roles="admin") == ["query_db"]


def test_filter_custom_name_and_order(guard: ToolGuard) -> None:
    tools = [{"id": "query_db"}, {"id": "drop_database"}, {"id": "get_user"}]
    kept = guard.filter(tools, name=lambda t: t["id"], roles="admin")
    assert kept == [tools[0], tools[2]]


def test_filter_accepts_generators(guard: ToolGuard) -> None:
    def gen() -> Iterable[str]:
        yield from ["get_user", "query_db"]

    assert guard.filter(gen(), roles="viewer") == ["get_user"]


# ------------------------------------------------------------------- protect


def test_protect_forms(guard: ToolGuard) -> None:
    @guard.protect
    def query_db(sql: str) -> str:
        """Run SQL."""
        return f"ran {sql}"

    @guard.protect()
    def get_user() -> str:
        return "user"

    @guard.protect("export_csv")
    def export(path: str) -> str:
        return path

    assert query_db.__name__ == "query_db"
    assert query_db.__doc__ == "Run SQL."
    assert query_db.__tool_rbac_name__ == "query_db"  # type: ignore[attr-defined]
    with guard.context({"roles": ["analyst"]}):
        assert query_db("1") == "ran 1"
        assert get_user() == "user"
        assert export("/tmp/x") == "/tmp/x"


def test_protect_denies_without_running_body(guard: ToolGuard) -> None:
    ran: list[str] = []

    @guard.protect
    def drop_database() -> None:
        ran.append("ran")

    with guard.context({"roles": ["admin"]}), pytest.raises(ToolDenied) as info:
        drop_database()
    assert ran == []
    assert info.value.decision.reason is Reason.DENIED_BY_RULE
    assert isinstance(info.value, PermissionError)
    with pytest.raises(ToolDenied):
        drop_database()  # no context at all
    assert ran == []


def test_protect_message_mode(basic: dict[str, Any]) -> None:
    guard = ToolGuard.from_dict(basic, roles_of, on_deny="message", deny_message="nope")
    calls: list[int] = []

    @guard.protect
    def query_db() -> str:
        calls.append(1)
        return "rows"

    @guard.protect(on_deny="raise")
    def export_csv() -> str:
        return "csv"

    with guard.context({"roles": ["viewer"]}):
        assert query_db() == "nope"
        with pytest.raises(ToolDenied):
            export_csv()
    assert calls == []
    assert ToolGuard.from_dict(basic, roles_of).deny_message == DEFAULT_DENY_MESSAGE


async def test_protect_async(guard: ToolGuard) -> None:
    ran: list[str] = []

    @guard.protect
    async def query_db() -> str:
        ran.append("x")
        return "rows"

    @guard.protect(on_deny="message")
    async def drop_database() -> str:
        ran.append("y")
        return "dropped"

    async with guard.acontext({"roles": ["admin"]}):
        assert await query_db() == "rows"
        assert await drop_database() == DEFAULT_DENY_MESSAGE
    with pytest.raises(ToolDenied):
        await query_db()
    assert ran == ["x"]


def test_protect_rejects_bad_names(guard: ToolGuard) -> None:
    with pytest.raises(ValueError, match="invalid tool name"):
        guard.protect("bad name")(lambda: None)
    with pytest.raises(ValueError, match="invalid tool name"):
        guard.protect(lambda: None)
    with pytest.raises(ValueError, match="on_deny"):
        guard.protect("x", on_deny="ignore")(lambda: None)  # type: ignore[arg-type]


def test_protected_function_checks_each_call(guard: ToolGuard) -> None:
    @guard.protect
    def query_db() -> str:
        return "rows"

    with guard.context({"roles": ["analyst"]}):
        assert query_db() == "rows"
    with guard.context({"roles": ["viewer"]}), pytest.raises(ToolDenied):
        query_db()


def test_policy_property(guard: ToolGuard) -> None:
    assert guard.policy.role_names == ("admin", "analyst", "viewer")


def test_sync_resolver_returning_non_coroutine_awaitable_fails_closed(basic: dict[str, Any]) -> None:
    class Awaitable:
        def __await__(self) -> Any:
            yield
            return ["admin"]

    guard = ToolGuard.from_dict(basic, lambda _: Awaitable())
    with guard.context(None):
        assert guard.check("get_user").reason is Reason.RESOLVER_ERROR
