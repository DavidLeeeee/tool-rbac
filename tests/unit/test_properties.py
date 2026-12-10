"""Property-based tests: invariants that must hold for any policy and input."""

from __future__ import annotations

import contextlib
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tool_rbac import ConfigError, Policy, Reason, parse_policy

NAME = st.text(alphabet="abcdefgh_", min_size=1, max_size=6)
PATTERN = st.text(alphabet="abcdefgh_*?", min_size=1, max_size=6)
ROLE = st.sampled_from(["r0", "r1", "r2", "r3"])


@st.composite
def policies(draw: st.DrawFn) -> dict[str, Any]:
    roles: dict[str, Any] = {}
    names = draw(st.lists(ROLE, min_size=1, max_size=4, unique=True))
    for index, name in enumerate(names):
        roles[name] = {
            "allow": draw(st.lists(PATTERN, max_size=4, unique=True)),
            "deny": draw(st.lists(PATTERN, max_size=2, unique=True)),
            # Only inherit from earlier roles: no cycles.
            "inherits": draw(st.lists(st.sampled_from(names[:index]), unique=True)) if index else [],
        }
    return {"version": 1, "roles": roles}


settings.register_profile("ci", max_examples=300, suppress_health_check=[HealthCheck.too_slow])
settings.load_profile("ci")


@given(policies(), st.lists(ROLE, max_size=4), NAME)
def test_deny_always_wins(data: dict[str, Any], roles: list[str], tool: str) -> None:
    policy = Policy.from_dict(data)
    decision = policy.decide(roles, tool)
    known = policy.known_roles(roles)
    denied = any(_match(p, tool) for r in known for p in policy.rules(r).deny_patterns)
    if denied:
        assert not decision.allowed
        assert decision.reason is Reason.DENIED_BY_RULE


@given(policies(), st.lists(ROLE, max_size=4), NAME)
def test_allowed_only_with_matching_allow(data: dict[str, Any], roles: list[str], tool: str) -> None:
    policy = Policy.from_dict(data)
    decision = policy.decide(roles, tool)
    if decision.allowed:
        known = policy.known_roles(roles)
        assert any(_match(p, tool) for r in known for p in policy.rules(r).allow_patterns)
        assert decision.reason is Reason.ALLOWED
        assert decision.matched


@given(policies(), st.lists(ROLE, max_size=4), NAME, ROLE)
def test_adding_a_role_never_removes_a_deny(
    data: dict[str, Any], roles: list[str], tool: str, extra: str
) -> None:
    policy = Policy.from_dict(data)
    if policy.decide(roles, tool).reason is Reason.DENIED_BY_RULE:
        assert not policy.decide([*roles, extra], tool).allowed


@given(policies(), st.lists(NAME, max_size=5, unique=True), st.lists(ROLE, max_size=4), NAME)
def test_undeclared_tools_are_always_denied(
    data: dict[str, Any], tools: list[str], roles: list[str], tool: str
) -> None:
    policy = Policy.from_dict({**data, "tools": tools})
    decision = policy.decide(roles, tool)
    if tool not in tools:
        assert not decision.allowed
    elif decision.allowed:
        assert decision.reason is Reason.ALLOWED


@given(policies(), st.lists(NAME, max_size=5, unique=True), st.lists(ROLE, max_size=4), NAME)
def test_declaring_tools_never_widens_access(
    data: dict[str, Any], tools: list[str], roles: list[str], tool: str
) -> None:
    if Policy.from_dict({**data, "tools": tools}).decide(roles, tool).allowed:
        assert Policy.from_dict(data).decide(roles, tool).allowed


@given(policies(), st.text(max_size=20))
def test_any_text_is_decided_without_crashing(data: dict[str, Any], tool: str) -> None:
    decision = Policy.from_dict(data).decide(["r0", "r1", "r2", "r3"], tool)
    assert isinstance(decision.allowed, bool)


@given(st.text(max_size=300))
def test_garbage_toml_never_crashes(text: str) -> None:
    with contextlib.suppress(ConfigError):
        parse_policy(text)


@given(st.text(max_size=300))
@settings(max_examples=200)
def test_garbage_json_never_crashes(text: str) -> None:
    with contextlib.suppress(ConfigError):
        parse_policy(text, "json")


@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=5),
        lambda children: (
            st.lists(children, max_size=3) | st.dictionaries(st.text(max_size=5), children, max_size=3)
        ),
        max_leaves=20,
    )
)
def test_arbitrary_structures_never_crash(data: object) -> None:
    with contextlib.suppress(ConfigError):
        Policy.from_dict(data)


def _match(raw: str, tool: str) -> bool:
    from tool_rbac.patterns import Pattern

    return Pattern.compile(raw).matches(tool)
