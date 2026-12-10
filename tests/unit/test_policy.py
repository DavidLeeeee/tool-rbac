from __future__ import annotations

from typing import Any

import pytest

from tool_rbac import ConfigError, Policy, Reason
from tool_rbac.policy import MAX_INHERIT_DEPTH, MAX_ROLES, MAX_TOTAL_PATTERNS, UNDECLARED_TOOL


def build(roles: dict[str, Any], **extra: Any) -> Policy:
    return Policy.from_dict({"version": 1, "roles": roles, **extra})


# ------------------------------------------------------------------ decisions


def test_allow_by_literal_and_wildcard(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    d = policy.decide(["viewer"], "get_user")
    assert d.allowed
    assert d.reason is Reason.ALLOWED
    assert d.matched == "viewer.allow: get_*"
    assert policy.decide(["viewer"], "search_docs").matched == "viewer.allow: search_docs"


def test_default_deny(basic: dict[str, Any]) -> None:
    d = Policy.from_dict(basic).decide(["viewer"], "query_db")
    assert not d.allowed
    assert d.reason is Reason.NO_RULE
    assert d.matched is None


def test_inheritance_reports_origin(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    assert policy.decide(["analyst"], "get_user").matched == "viewer.allow: get_*"
    assert policy.decide(["analyst"], "query_db").matched == "analyst.allow: query_db"


def test_deny_beats_allow_across_roles(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    d = policy.decide(["viewer", "admin"], "drop_database")
    assert not d.allowed
    assert d.reason is Reason.DENIED_BY_RULE
    assert d.matched == "admin.deny: drop_database"


def test_deny_is_inherited() -> None:
    policy = build({"base": {"deny": ["rm"]}, "child": {"inherits": ["base"], "allow": ["*"]}})
    assert policy.decide(["child"], "rm").reason is Reason.DENIED_BY_RULE
    assert policy.decide(["child"], "ls").allowed


def test_multiple_roles_union(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    d = policy.decide(["viewer", "analyst"], "query_db")
    assert d.allowed
    assert d.roles == ("analyst", "viewer")


def test_undeclared_tool_is_denied_even_by_wildcard(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    d = policy.decide(["admin"], "secret_tool")
    assert not d.allowed
    assert d.reason is Reason.NO_RULE
    assert d.matched == UNDECLARED_TOOL
    assert d.roles == ("admin",)
    # Declared tools are still decided by the rules.
    assert policy.decide(["admin"], "query_db").allowed
    assert policy.decide(["admin"], "drop_database").reason is Reason.DENIED_BY_RULE


def test_undeclared_check_runs_after_role_and_name_checks(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    assert policy.decide(["ghost"], "secret_tool").reason is Reason.NO_ROLE
    assert policy.decide(["admin"], "bad name").reason is Reason.INVALID_TOOL


def test_without_tools_list_wildcard_allows_any_name() -> None:
    policy = build({"admin": {"allow": ["*"]}})
    assert policy.tools is None
    assert policy.decide(["admin"], "secret_tool").allowed


def test_empty_tools_list_denies_everything() -> None:
    policy = build({"admin": {"allow": ["*"]}}, tools=[])
    assert policy.decide(["admin"], "anything").matched == UNDECLARED_TOOL


def test_single_role_string_is_not_split_into_characters() -> None:
    policy = build({"a": {"allow": ["x"]}, "admin": {"allow": ["y"]}})
    assert policy.decide("admin", "y").allowed
    assert policy.decide("admin", "y").roles == ("admin",)
    assert not policy.decide("admin", "x").allowed


def test_unknown_roles_are_ignored(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    assert policy.decide(["ghost"], "get_user").reason is Reason.NO_ROLE
    assert policy.decide(["ghost", "viewer"], "get_user").roles == ("viewer",)
    assert policy.decide([], "get_user").reason is Reason.NO_ROLE


@pytest.mark.parametrize("tool", ["", "get user", None, 3, "get_​user", "x" * 300])
def test_invalid_tool_names_are_denied(basic: dict[str, Any], tool: object) -> None:
    d = Policy.from_dict(basic).decide(["admin"], tool)
    assert not d.allowed
    assert d.reason is Reason.INVALID_TOOL


def test_invalid_tool_display_is_safe(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    assert policy.decide(["admin"], "bad name").tool == "bad name"
    assert policy.decide(["admin"], "bad\nname").tool == "<invalid>"
    assert policy.decide(["admin"], 7).tool == "<invalid>"


def test_decisions_are_cached_and_identical(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    assert policy.decide(["viewer"], "get_user") is policy.decide(["viewer", "viewer"], "get_user")


def test_allowed_tools_and_inspection(basic: dict[str, Any]) -> None:
    policy = Policy.from_dict(basic)
    assert policy.allowed_tools(["analyst"]) == ("export_csv", "get_user", "query_db", "search_docs")
    assert policy.role_names == ("admin", "analyst", "viewer")
    assert policy.tools == frozenset(basic["tools"])
    assert policy.rules("analyst").allow_patterns == ("query_db", "export_csv", "search_docs", "get_*")
    assert policy.rules("admin").deny_patterns == ("drop_database",)
    assert "admin" in repr(policy)


def test_allowed_tools_requires_tools_list() -> None:
    with pytest.raises(ValueError):
        build({"a": {"allow": ["x"]}}).allowed_tools(["a"])


def test_diamond_inheritance_is_deduplicated() -> None:
    policy = build(
        {
            "base": {"allow": ["read"]},
            "left": {"inherits": ["base"]},
            "right": {"inherits": ["base"]},
            "top": {"inherits": ["left", "right"]},
        }
    )
    assert policy.rules("top").allow_patterns == ("read",)


def test_wide_diamond_chain_stays_fast() -> None:
    # Each level reaches the level below through two roles: naive expansion is 2**15 paths.
    roles: dict[str, Any] = {"l0": {"allow": ["x"]}}
    for i in range(1, 16):
        roles[f"a{i}"] = {"inherits": [f"l{i - 1}"]}
        roles[f"b{i}"] = {"inherits": [f"l{i - 1}"]}
        roles[f"l{i}"] = {"inherits": [f"a{i}", f"b{i}"]}
    policy = build(roles)
    assert policy.decide(["l15"], "x").allowed
    assert policy.rules("l15").allow_patterns == ("x",)


# ------------------------------------------------------------------ validation


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([], "table/object"),
        ({"roles": {}}, "missing required key 'version'"),
        ({"version": 1}, "missing required key 'roles'"),
        ({"version": 2, "roles": {}}, "unsupported version"),
        ({"version": True, "roles": {}}, "unsupported version"),
        ({"version": "1", "roles": {}}, "unsupported version"),
        ({"version": 1, "roles": {}, "default": "allow"}, "unknown key"),
        ({"version": 1, "roles": []}, "roles"),
        ({"version": 1, "roles": {"a b": {}}}, "role names"),
        ({"version": 1, "roles": {"a": []}}, "must be a table"),
        ({"version": 1, "roles": {"a": {"alow": ["x"]}}}, "unknown key"),
        ({"version": 1, "roles": {"a": {"allow": "x"}}}, "list of strings"),
        ({"version": 1, "roles": {"a": {"allow": [1]}}}, "must be a string"),
        ({"version": 1, "roles": {"a": {"allow": ["x", "x"]}}}, "duplicate"),
        ({"version": 1, "roles": {"a": {"allow": ["bad name"]}}}, "may only contain"),
        ({"version": 1, "roles": {"a": {"deny": [""]}}}, "length"),
        ({"version": 1, "roles": {"a": {"inherits": ["a"]}}}, "itself"),
        ({"version": 1, "roles": {"a": {"inherits": ["ghost"]}}}, "unknown role"),
        ({"version": 1, "roles": {"a": {"inherits": ["b"]}, "b": {"inherits": ["a"]}}}, "cycle"),
        ({"version": 1, "roles": {}, "tools": "x"}, "list of strings"),
        ({"version": 1, "roles": {}, "tools": ["get_*"]}, "no wildcards"),
        ({"version": 1, "roles": {}, "tools": ["a", "a"]}, "duplicate"),
    ],
)
def test_invalid_policies(data: object, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        Policy.from_dict(data)


def test_cycle_message_names_the_loop() -> None:
    with pytest.raises(ConfigError, match="a -> b -> c -> a"):
        build({"a": {"inherits": ["b"]}, "b": {"inherits": ["c"]}, "c": {"inherits": ["a"]}})


def _chain(length: int, *, top_first: bool) -> dict[str, Any]:
    roles: dict[str, Any] = {"r0": {"allow": ["x"]}}
    for i in range(1, length + 1):
        roles[f"r{i}"] = {"inherits": [f"r{i - 1}"]}
    return dict(reversed(roles.items())) if top_first else roles


@pytest.mark.parametrize("top_first", [True, False], ids=["recursion-guard", "memoised-depth"])
def test_inheritance_depth_limit(top_first: bool) -> None:
    with pytest.raises(ConfigError, match="deeper than"):
        build(_chain(MAX_INHERIT_DEPTH + 1, top_first=top_first))


@pytest.mark.parametrize("top_first", [True, False])
def test_inheritance_at_depth_limit_is_fine(top_first: bool) -> None:
    policy = build(_chain(MAX_INHERIT_DEPTH - 1, top_first=top_first))
    assert policy.decide([f"r{MAX_INHERIT_DEPTH - 1}"], "x").allowed


def test_role_count_limit() -> None:
    with pytest.raises(ConfigError, match="too many roles"):
        build({f"r{i}": {} for i in range(MAX_ROLES + 1)})


def test_total_pattern_limit() -> None:
    roles = {
        f"r{i}": {"allow": [f"t{i}_{j}" for j in range(1000)]} for i in range(MAX_TOTAL_PATTERNS // 1000 + 1)
    }
    with pytest.raises(ConfigError, match="too many patterns"):
        build(roles)


def test_list_limit() -> None:
    with pytest.raises(ConfigError, match="too many entries"):
        build({"a": {"allow": [f"t{i}" for i in range(1001)]}})


# -------------------------------------------------------------------- warnings


def test_warnings(basic: dict[str, Any]) -> None:
    basic["roles"]["viewer"]["allow"].append("serch_docs")
    basic["roles"]["empty"] = {}
    warnings = Policy.from_dict(basic).warnings
    assert any("'serch_docs'" in w and "typo" in w for w in warnings)
    assert any("'empty' allows nothing" in w for w in warnings)
    assert any("'drop_database' is not allowed for any role" in w for w in warnings)


def test_no_roles_warning() -> None:
    assert any("no roles" in w for w in build({}).warnings)
