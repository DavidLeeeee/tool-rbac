"""ToolGuard: the public entry point."""

from __future__ import annotations

import functools
import inspect
import itertools
import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Generic, Literal, TypeAlias, TypeVar, cast, overload

from tool_rbac.config import load_policy
from tool_rbac.decision import Decision, Reason
from tool_rbac.errors import ToolDenied
from tool_rbac.patterns import is_valid_tool_name
from tool_rbac.policy import Policy

# One module-level ContextVar for every instance (the Python docs advise against creating
# them per instance: a context keeps each one alive). Each instance owns one key in it.
_SLOTS: ContextVar[Mapping[int, Any]] = ContextVar("tool_rbac_slots", default=MappingProxyType({}))
_SLOT_KEYS = itertools.count()
_V = TypeVar("_V")


class _Slot(Generic[_V]):
    """A per-instance value in the current context, with the ``ContextVar`` interface."""

    __slots__ = ("_default", "_key")

    def __init__(self, default: _V) -> None:
        self._key = next(_SLOT_KEYS)
        self._default = default

    def get(self) -> _V:
        return cast(_V, _SLOTS.get().get(self._key, self._default))

    def set(self, value: _V) -> Token[Mapping[int, Any]]:
        return _SLOTS.set(MappingProxyType({**_SLOTS.get(), self._key: value}))

    def reset(self, token: Token[Mapping[int, Any]]) -> None:
        _SLOTS.reset(token)


__all__ = ["DEFAULT_DENY_MESSAGE", "OnDeny", "RolesValue", "ToolGuard"]

logger = logging.getLogger("tool_rbac")

RolesValue: TypeAlias = "str | Iterable[str] | None"
OnDeny: TypeAlias = Literal["raise", "message"]

DEFAULT_DENY_MESSAGE = "Permission denied: you are not allowed to use this tool."
"""Returned to the model in ``on_deny="message"`` mode. Reveals nothing about the policy."""

MAX_ROLES_PER_CALLER = 256

T = TypeVar("T")
F = TypeVar("F", bound=Callable[..., Any])

_UNSET: Any = object()


@dataclass(frozen=True, slots=True)
class _Scope:
    roles: tuple[str, ...]
    failed: bool = False


def normalize_roles(value: object) -> tuple[str, ...]:
    """Turn a resolver's return value into a tuple of role names.

    Accepts ``None``, a single string, or a list/tuple/set/frozenset of strings.
    Anything else raises :class:`TypeError`.
    """
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple, set, frozenset)):
        if len(value) > MAX_ROLES_PER_CALLER:
            raise ValueError(f"a caller may hold at most {MAX_ROLES_PER_CALLER} roles")
        for item in value:
            if not isinstance(item, str):
                raise TypeError(f"role names must be strings, got {type(item).__name__}")
        return tuple(value)
    raise TypeError(
        f"the role resolver must return a str, a list/tuple/set of str, or None; got {type(value).__name__}"
    )


def _default_tool_name(tool: object) -> object:
    if isinstance(tool, str):
        return tool
    # A @guard.protect("name") function must be filtered under the same name it is checked with.
    for attr in ("__tool_rbac_name__", "name", "__name__"):
        value = getattr(tool, attr, None)
        if isinstance(value, str):
            return value
    return None


def _is_async_callable(func: object) -> bool:
    return inspect.iscoroutinefunction(func) or inspect.iscoroutinefunction(
        getattr(func, "__call__", None)  # noqa: B004 - callable objects with async __call__
    )


class ToolGuard:
    """Decides and enforces which tools the current caller may use.

    Two enforcement points, always used together:

    1. :meth:`filter` removes forbidden tools before the list reaches the model.
    2. :meth:`protect` re-checks right before a tool body runs. This is the
       real security boundary: it holds even if the model asks for a tool it
       was never shown.

    Example::

        guard = ToolGuard.from_file("tool-rbac.toml", resolve_roles=lambda ctx: ctx["roles"])

        @guard.protect
        def delete_user(user_id: str) -> None: ...

        with guard.context({"roles": ["admin"]}):
            delete_user("u1")
    """

    __slots__ = (
        "_deny_message",
        "_on_decision",
        "_on_deny",
        "_policy",
        "_resolver",
        "_resolver_is_async",
        "_scope",
    )

    def __init__(
        self,
        policy: Policy,
        resolve_roles: Callable[[Any], RolesValue | Awaitable[RolesValue]],
        *,
        on_decision: Callable[[Decision], object] | None = None,
        on_deny: OnDeny = "raise",
        deny_message: str = DEFAULT_DENY_MESSAGE,
    ) -> None:
        if not isinstance(policy, Policy):
            raise TypeError("policy must be a tool_rbac.Policy (use ToolGuard.from_file / from_dict)")
        if not callable(resolve_roles):
            raise TypeError("resolve_roles must be callable")
        if on_decision is not None and not callable(on_decision):
            raise TypeError("on_decision must be callable")
        _check_on_deny(on_deny)
        self._policy = policy
        self._resolver = resolve_roles
        self._resolver_is_async = _is_async_callable(resolve_roles)
        self._on_decision = on_decision
        self._on_deny: OnDeny = on_deny
        self._deny_message = deny_message
        self._scope: _Slot[_Scope | None] = _Slot(None)

    # ------------------------------------------------------------- creation

    @classmethod
    def from_file(
        cls,
        path: str | os.PathLike[str],
        resolve_roles: Callable[[Any], RolesValue | Awaitable[RolesValue]],
        **kwargs: Any,
    ) -> ToolGuard:
        """Load a ``.toml`` or ``.json`` policy file and build a guard."""
        return cls(load_policy(path), resolve_roles, **kwargs)

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        resolve_roles: Callable[[Any], RolesValue | Awaitable[RolesValue]],
        **kwargs: Any,
    ) -> ToolGuard:
        """Build a guard from an already-parsed policy mapping."""
        return cls(Policy.from_dict(data), resolve_roles, **kwargs)

    @property
    def policy(self) -> Policy:
        return self._policy

    @property
    def deny_message(self) -> str:
        return self._deny_message

    # -------------------------------------------------------------- context

    @contextmanager
    def context(self, ctx: Any) -> Iterator[None]:
        """Set the caller for the enclosed block (thread- and asyncio-safe).

        Roles are resolved once, on entry. If the resolver fails, every
        check inside the block is denied with ``Reason.RESOLVER_ERROR``.
        """
        if self._resolver_is_async:
            raise TypeError("resolve_roles is async: use 'async with guard.acontext(ctx)'")
        token = self._scope.set(self._resolve_sync(ctx))
        try:
            yield
        finally:
            self._scope.reset(token)

    @asynccontextmanager
    async def acontext(self, ctx: Any) -> AsyncIterator[None]:
        """Async version of :meth:`context`; supports async resolvers."""
        token = self._scope.set(await self._resolve_async(ctx))
        try:
            yield
        finally:
            self._scope.reset(token)

    def current_roles(self) -> tuple[str, ...] | None:
        """Roles of the active context, or ``None`` outside any context."""
        scope = self._scope.get()
        if scope is None or scope.failed:
            return None
        return scope.roles

    def _resolve_sync(self, ctx: Any) -> _Scope:
        try:
            value = self._resolver(ctx)
            if inspect.isawaitable(value):
                if inspect.iscoroutine(value):
                    value.close()
                raise TypeError("resolve_roles returned an awaitable: use 'async with guard.acontext(ctx)'")
            return self._make_scope(value)
        except Exception:
            logger.error("tool_rbac: role resolver failed; denying all tools in this context", exc_info=True)
            return _Scope((), failed=True)

    async def _resolve_async(self, ctx: Any) -> _Scope:
        try:
            value = self._resolver(ctx)
            if inspect.isawaitable(value):
                value = await value
            return self._make_scope(value)
        except Exception:
            logger.error("tool_rbac: role resolver failed; denying all tools in this context", exc_info=True)
            return _Scope((), failed=True)

    def _make_scope(self, value: object) -> _Scope:
        roles = normalize_roles(value)
        unknown = sorted(set(roles) - set(self._policy.known_roles(roles)))
        if unknown:
            logger.warning("tool_rbac: ignoring roles not defined in the policy: %s", unknown[:10])
        return _Scope(roles)

    # ---------------------------------------------------------------- check

    def check(self, tool: object, *, ctx: Any = _UNSET, roles: RolesValue = None) -> Decision:
        """Decide whether *tool* may be called and report it to ``on_decision``.

        Uses the active :meth:`context` by default. Pass ``ctx=`` to resolve a
        caller explicitly, or ``roles=`` to skip the resolver.
        """
        if roles is not None and ctx is not _UNSET:
            raise TypeError("pass either ctx= or roles=, not both")
        scope: _Scope | None
        if roles is not None:
            scope = _Scope(normalize_roles(roles))
        elif ctx is not _UNSET:
            if self._resolver_is_async:
                raise TypeError("resolve_roles is async: use 'async with guard.acontext(ctx)'")
            scope = self._resolve_sync(ctx)
        else:
            scope = self._scope.get()

        if scope is None:
            decision = self._policy.decide((), tool)
        elif scope.failed:
            base = self._policy.decide((), tool)
            decision = (
                base
                if base.reason is Reason.INVALID_TOOL
                else Decision(False, base.tool, (), Reason.RESOLVER_ERROR)
            )
        else:
            decision = self._policy.decide(scope.roles, tool)
        self._emit(decision)
        return decision

    def is_allowed(self, tool: object, *, ctx: Any = _UNSET, roles: RolesValue = None) -> bool:
        """Shorthand for ``check(...).allowed``."""
        return self.check(tool, ctx=ctx, roles=roles).allowed

    def filter(
        self,
        tools: Iterable[T],
        *,
        name: Callable[[T], object] | None = None,
        roles: RolesValue = None,
    ) -> list[T]:
        """Return only the tools the caller may use, in their original order.

        Tool names are taken from strings, a ``.name`` attribute or
        ``__name__``; pass ``name=`` to override. Tools without a valid name
        are dropped.
        """
        get_name = name if name is not None else _default_tool_name
        return [tool for tool in tools if self.check(get_name(tool), roles=roles).allowed]

    # -------------------------------------------------------------- protect

    @overload
    def protect(self, name: F, /) -> F: ...

    @overload
    def protect(self, name: str | None = None, /, *, on_deny: OnDeny | None = None) -> Callable[[F], F]: ...

    def protect(
        self, name: str | F | None = None, /, *, on_deny: OnDeny | None = None
    ) -> F | Callable[[F], F]:
        """Decorator that checks permission right before the function runs.

        Use as ``@guard.protect``, ``@guard.protect()`` or
        ``@guard.protect("tool_name", on_deny="message")``. The tool name
        defaults to the function name. Works with sync and async functions.

        On denial: raises :class:`ToolDenied` (``on_deny="raise"``) or returns
        the guard's deny message without running the body (``"message"``).
        """
        if callable(name):
            return self._protect(name, None, on_deny)
        return lambda func: self._protect(func, name, on_deny)

    def _protect(self, func: F, name: str | None, on_deny: OnDeny | None) -> F:
        tool_name = name if name is not None else getattr(func, "__name__", None)
        if not is_valid_tool_name(tool_name):
            raise ValueError(f"invalid tool name for protect(): {tool_name!r}")
        mode: OnDeny = on_deny if on_deny is not None else self._on_deny
        _check_on_deny(mode)

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                decision = self.check(tool_name)
                if not decision.allowed:
                    return self._denied(decision, mode)
                return await func(*args, **kwargs)

            wrapper: Callable[..., Any] = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                decision = self.check(tool_name)
                if not decision.allowed:
                    return self._denied(decision, mode)
                return func(*args, **kwargs)

            wrapper = sync_wrapper

        wrapper.__tool_rbac_name__ = tool_name  # type: ignore[attr-defined]
        return cast(F, wrapper)

    def _denied(self, decision: Decision, mode: OnDeny) -> str:
        if mode == "raise":
            raise ToolDenied(decision)
        return self._deny_message

    def _emit(self, decision: Decision) -> None:
        if not decision.allowed:
            logger.debug("tool_rbac: denied %r (%s)", decision.tool, decision.reason.value)
        if self._on_decision is None:
            return
        try:
            self._on_decision(decision)
        except Exception:
            logger.exception("tool_rbac: on_decision hook raised; the decision is unchanged")

    def __repr__(self) -> str:
        return f"ToolGuard({self._policy!r}, on_deny={self._on_deny!r})"


def _check_on_deny(value: object) -> None:
    if value not in ("raise", "message"):
        raise ValueError(f"on_deny must be 'raise' or 'message', got {value!r}")
