"""Validated, immutable permission policy."""

from __future__ import annotations

import functools
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from tool_rbac.decision import Decision, Reason
from tool_rbac.errors import ConfigError
from tool_rbac.patterns import Pattern, is_valid_role_name, is_valid_tool_name

__all__ = ["UNDECLARED_TOOL", "Policy", "RoleRules"]

UNDECLARED_TOOL = "tools: not declared"
"""``Decision.matched`` when a tool is denied because the ``tools`` list does not name it."""

SUPPORTED_VERSIONS = (1,)
MAX_ROLES = 1_000
MAX_PATTERNS_PER_LIST = 1_000
MAX_TOTAL_PATTERNS = 10_000
MAX_TOOLS = 10_000
MAX_INHERIT_DEPTH = 32
_CACHE_SIZE = 4_096

_TOP_KEYS = frozenset({"version", "roles", "tools"})
_ROLE_KEYS = frozenset({"allow", "deny", "inherits"})


@dataclass(frozen=True, slots=True)
class _Rule:
    origin: str
    pattern: Pattern


@dataclass(frozen=True, slots=True)
class RoleRules:
    """The effective rules of one role, with inherited rules already merged."""

    allow: tuple[_Rule, ...]
    deny: tuple[_Rule, ...]

    @property
    def allow_patterns(self) -> tuple[str, ...]:
        return tuple(rule.pattern.raw for rule in self.allow)

    @property
    def deny_patterns(self) -> tuple[str, ...]:
        return tuple(rule.pattern.raw for rule in self.deny)


class Policy:
    """An immutable, validated policy.

    Build one with :meth:`from_dict` or :func:`tool_rbac.load_policy`. Every
    problem is reported as a :class:`~tool_rbac.ConfigError` at build time.
    """

    __slots__ = ("_decide_cached", "_roles", "_tools", "_warnings")

    def __init__(
        self,
        roles: Mapping[str, RoleRules],
        tools: frozenset[str] | None,
        warnings: tuple[str, ...] = (),
    ) -> None:
        self._roles: Mapping[str, RoleRules] = MappingProxyType(dict(roles))
        self._tools = tools
        self._warnings = warnings
        self._decide_cached = functools.lru_cache(maxsize=_CACHE_SIZE)(self._decide_uncached)

    # ------------------------------------------------------------------ build

    @classmethod
    def from_dict(cls, data: object) -> Policy:
        """Validate *data* (as parsed from TOML or JSON) and build a policy."""
        if not isinstance(data, Mapping):
            raise ConfigError(f"policy must be a table/object, got {type(data).__name__}")
        _check_top_level_roles(data)
        _check_keys(data, _TOP_KEYS, where="policy")

        if "version" not in data:
            raise ConfigError("missing required key 'version'", where="policy")
        version = data["version"]
        if type(version) is not int or version not in SUPPORTED_VERSIONS:
            raise ConfigError(
                f"unsupported version {version!r}; supported: {list(SUPPORTED_VERSIONS)}",
                where="version",
            )

        if "roles" not in data:
            raise ConfigError("missing required key 'roles'", where="policy")
        raw_roles = data["roles"]
        if not isinstance(raw_roles, Mapping):
            raise ConfigError("must be a table/object of roles", where="roles")
        if len(raw_roles) > MAX_ROLES:
            raise ConfigError(f"too many roles (max {MAX_ROLES})", where="roles")

        own: dict[str, tuple[list[Pattern], list[Pattern], list[str]]] = {}
        for name, body in raw_roles.items():
            where = f"roles.{name}"
            if not is_valid_role_name(name):
                raise ConfigError(
                    "role names may only contain letters, digits, '_', '.', ':', '-'",
                    where=f"roles.{name!r}",
                )
            if not isinstance(body, Mapping):
                raise ConfigError("must be a table/object", where=where)
            _check_keys(body, _ROLE_KEYS, where=where)
            allow = _patterns(body.get("allow", []), where=f"{where}.allow")
            deny = _patterns(body.get("deny", []), where=f"{where}.deny")
            inherits = _role_refs(body.get("inherits", []), where=f"{where}.inherits")
            own[name] = (allow, deny, inherits)

        for name, (_, _, inherits) in own.items():
            for parent in inherits:
                if parent == name:
                    raise ConfigError("a role cannot inherit from itself", where=f"roles.{name}.inherits")
                if parent not in own:
                    raise ConfigError(f"unknown role {parent!r}", where=f"roles.{name}.inherits")

        total = sum(len(allow) + len(deny) for allow, deny, _ in own.values())
        if total > MAX_TOTAL_PATTERNS:
            raise ConfigError(f"too many patterns in total (max {MAX_TOTAL_PATTERNS})", where="roles")

        effective = _resolve_all(own)

        tools: frozenset[str] | None = None
        if "tools" in data:
            tools = _tool_list(data["tools"])

        return cls(effective, tools, _collect_warnings(effective, tools))

    # ---------------------------------------------------------------- inspect

    @property
    def role_names(self) -> tuple[str, ...]:
        """All role names, sorted."""
        return tuple(sorted(self._roles))

    @property
    def tools(self) -> frozenset[str] | None:
        """The declared tool list, or ``None`` if the policy has no ``tools`` key."""
        return self._tools

    @property
    def warnings(self) -> tuple[str, ...]:
        """Non-fatal problems found while building, e.g. patterns that match no tool."""
        return self._warnings

    def rules(self, role: str) -> RoleRules:
        """Effective rules of *role* (inheritance merged). Raises :class:`KeyError`."""
        return self._roles[role]

    def known_roles(self, roles: Iterable[str]) -> tuple[str, ...]:
        """The subset of *roles* this policy defines, sorted and de-duplicated."""
        return tuple(sorted({role for role in roles if role in self._roles}))

    # ----------------------------------------------------------------- decide

    def decide(self, roles: Iterable[str], tool: object) -> Decision:
        """Decide whether a caller holding *roles* may call *tool*.

        Order: invalid tool name -> no known role -> not in the declared
        ``tools`` list (if there is one) -> any ``deny`` match -> any
        ``allow`` match -> deny by default.

        A single role may be passed as a plain string.
        """
        if isinstance(roles, str):
            roles = (roles,)
        known = self.known_roles(roles)
        if not isinstance(tool, str) or not is_valid_tool_name(tool):
            shown = tool if isinstance(tool, str) and len(tool) <= 64 and tool.isprintable() else "<invalid>"
            return Decision(False, shown, known, Reason.INVALID_TOOL)
        if not known:
            return Decision(False, tool, known, Reason.NO_ROLE)
        if self._tools is not None and tool not in self._tools:
            return Decision(False, tool, known, Reason.NO_RULE, UNDECLARED_TOOL)
        result: Decision = self._decide_cached(known, tool)
        return result

    def _decide_uncached(self, known: tuple[str, ...], tool: str) -> Decision:
        for role in known:
            for rule in self._roles[role].deny:
                if rule.pattern.matches(tool):
                    return Decision(
                        False, tool, known, Reason.DENIED_BY_RULE, f"{rule.origin}.deny: {rule.pattern.raw}"
                    )
        for role in known:
            for rule in self._roles[role].allow:
                if rule.pattern.matches(tool):
                    return Decision(
                        True, tool, known, Reason.ALLOWED, f"{rule.origin}.allow: {rule.pattern.raw}"
                    )
        return Decision(False, tool, known, Reason.NO_RULE)

    def allowed_tools(self, roles: Iterable[str]) -> tuple[str, ...]:
        """Tools from the declared ``tools`` list that *roles* may call.

        Raises :class:`ValueError` if the policy declares no ``tools`` list.
        """
        if self._tools is None:
            raise ValueError("the policy has no 'tools' list")
        known = self.known_roles(roles)
        return tuple(sorted(t for t in self._tools if self.decide(known, t).allowed))

    def __repr__(self) -> str:
        return f"Policy(roles={list(self.role_names)!r}, tools={len(self._tools or ())})"


# ---------------------------------------------------------------------- helpers


def _check_keys(table: Mapping[Any, Any], allowed: frozenset[str], *, where: str) -> None:
    unknown = [key for key in table if key not in allowed]
    if unknown:
        raise ConfigError(
            f"unknown key(s) {sorted(map(str, unknown))}; allowed: {sorted(allowed)}", where=where
        )


def _check_top_level_roles(data: Mapping[Any, Any]) -> None:
    """Point at the likely mistake when a role is written as ``[manager]`` instead of ``[roles.manager]``."""
    for key, value in data.items():
        if key in _TOP_KEYS or not isinstance(value, Mapping):
            continue
        if value.keys() and set(value.keys()) <= _ROLE_KEYS:
            shown = key if isinstance(key, str) and is_valid_role_name(key) else "<name>"
            raise ConfigError(
                f"unknown top-level table {str(key)!r}: roles must be written as [roles.{shown}]",
                where="policy",
            )


def _string_list(value: object, *, where: str, limit: int) -> list[str]:
    if not isinstance(value, list):
        raise ConfigError(f"must be a list of strings, got {type(value).__name__}", where=where)
    if len(value) > limit:
        raise ConfigError(f"too many entries (max {limit})", where=where)
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ConfigError(f"must be a string, got {type(item).__name__}", where=f"{where}[{index}]")
    if len(set(value)) != len(value):
        raise ConfigError("contains duplicate entries", where=where)
    return value


def _patterns(value: object, *, where: str) -> list[Pattern]:
    compiled = []
    for index, raw in enumerate(_string_list(value, where=where, limit=MAX_PATTERNS_PER_LIST)):
        try:
            compiled.append(Pattern.compile(raw))
        except ValueError as exc:
            raise ConfigError(str(exc), where=f"{where}[{index}]") from None
    return compiled


def _role_refs(value: object, *, where: str) -> list[str]:
    return _string_list(value, where=where, limit=MAX_ROLES)


def _tool_list(value: object) -> frozenset[str]:
    names = _string_list(value, where="tools", limit=MAX_TOOLS)
    for index, name in enumerate(names):
        if not is_valid_tool_name(name):
            raise ConfigError(
                "tool names may only contain letters, digits, '_', '.', ':', '/', '-' (no wildcards)",
                where=f"tools[{index}]",
            )
    return frozenset(names)


_VISITING, _DONE = 1, 2


def _resolve_all(
    own: Mapping[str, tuple[list[Pattern], list[Pattern], list[str]]],
) -> dict[str, RoleRules]:
    """Merge inherited rules. Detects cycles and over-deep chains.

    Each role is visited once (memoised), so diamond-shaped inheritance stays
    linear, and recursion is bounded by ``MAX_INHERIT_DEPTH``.
    """
    state: dict[str, int] = {}
    depth: dict[str, int] = {}
    effective: dict[str, RoleRules] = {}

    def too_deep(role: str) -> ConfigError:
        return ConfigError(
            f"inheritance deeper than {MAX_INHERIT_DEPTH} levels", where=f"roles.{role}.inherits"
        )

    def visit(role: str, chain: tuple[str, ...]) -> None:
        if state.get(role) == _DONE:
            return
        if state.get(role) == _VISITING:
            cycle = " -> ".join((*chain[chain.index(role) :], role))
            raise ConfigError(f"inheritance cycle: {cycle}", where=f"roles.{role}.inherits")
        if len(chain) > MAX_INHERIT_DEPTH:
            raise too_deep(chain[0])
        state[role] = _VISITING
        role_allow, role_deny, parents = own[role]
        for parent in parents:
            visit(parent, (*chain, role))
        depth[role] = 1 + max((depth[p] for p in parents), default=0)
        if depth[role] > MAX_INHERIT_DEPTH:
            raise too_deep(role)
        allow = [_Rule(role, p) for p in role_allow]
        deny = [_Rule(role, p) for p in role_deny]
        for parent in parents:
            allow.extend(effective[parent].allow)
            deny.extend(effective[parent].deny)
        effective[role] = RoleRules(_dedupe(allow), _dedupe(deny))
        state[role] = _DONE

    for name in own:
        visit(name, ())
    return {name: effective[name] for name in own}


def _dedupe(rules: list[_Rule]) -> tuple[_Rule, ...]:
    seen: set[tuple[str, str]] = set()
    out: list[_Rule] = []
    for rule in rules:
        key = (rule.origin, rule.pattern.raw)
        if key not in seen:
            seen.add(key)
            out.append(rule)
    return tuple(out)


def _collect_warnings(roles: Mapping[str, RoleRules], tools: frozenset[str] | None) -> tuple[str, ...]:
    warnings: list[str] = []
    if not roles:
        warnings.append("policy defines no roles: every tool call will be denied")
    for name, rules in sorted(roles.items()):
        if not rules.allow:
            warnings.append(f"role {name!r} allows nothing")
    if tools is not None:
        for name, rules in sorted(roles.items()):
            for rule in (*rules.allow, *rules.deny):
                if rule.origin == name and not any(rule.pattern.matches(t) for t in tools):
                    warnings.append(
                        f"pattern {rule.pattern.raw!r} in role {name!r} matches no declared tool (typo?)"
                    )
        allowed_somewhere = {
            tool
            for tool in tools
            for rules in roles.values()
            if any(r.pattern.matches(tool) for r in rules.allow)
            and not any(r.pattern.matches(tool) for r in rules.deny)
        }
        for tool in sorted(tools - allowed_somewhere):
            warnings.append(f"tool {tool!r} is not allowed for any role")
    return tuple(warnings)
