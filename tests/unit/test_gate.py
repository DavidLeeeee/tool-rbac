from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from tool_rbac import ConfigError, Decision, Policy, RBACGate

FIXTURES = Path(__file__).parent.parent / "fixtures"


@dataclass
class Principal:
    roles: Any = ("viewer",)


@dataclass
class Ctx:
    tool: Any
    principal: Any = field(default_factory=Principal)
    phase: str = "call"


def test_gate_allows_and_denies(basic: dict[str, Any]) -> None:
    gate = RBACGate(Policy.from_dict(basic))
    assert gate.check(Ctx("get_user")) == {"verdict": "allow", "reason": "allowed (viewer.allow: get_*)"}
    assert gate.check(Ctx("query_db")) == {"verdict": "deny", "reason": "no_rule"}
    assert gate.check(Ctx("drop_database", Principal(("admin",)))) == {
        "verdict": "deny",
        "reason": "denied_by_rule (admin.deny: drop_database)",
    }
    assert gate.check(Ctx("unlisted", Principal(("admin",))))["reason"] == "no_rule (tools: not declared)"
    assert gate.check(Ctx("get_user", None)) == {"verdict": "deny", "reason": "no_role"}
    assert gate.check(Ctx("get_user", Principal("viewer")))["verdict"] == "allow"
    assert gate.check(Ctx("get_user", Principal(None)))["reason"] == "no_role"
    assert gate.check(Ctx("get_user", Principal(["viewer", 3])))["reason"] == "invalid_roles"
    assert gate.check(Ctx(None))["reason"] == "invalid_tool"
    assert gate.name == "rbac"
    assert gate.config_section == "rbac"
    assert repr(gate).startswith("RBACGate(")


def test_on_decision_hook(basic: dict[str, Any], caplog: pytest.LogCaptureFixture) -> None:
    seen: list[Decision] = []
    RBACGate(Policy.from_dict(basic), on_decision=seen.append).check(Ctx("get_user"))
    assert seen[0].allowed
    assert seen[0].tool == "get_user"

    def boom(decision: Decision) -> None:
        raise RuntimeError("audit down")

    with caplog.at_level(logging.ERROR, "tool_rbac"):
        result = RBACGate(Policy.from_dict(basic), on_decision=boom).check(Ctx("get_user"))
    assert result["verdict"] == "allow"
    assert "on_decision hook failed" in caplog.text
    with pytest.raises(TypeError, match="on_decision"):
        RBACGate(Policy.from_dict(basic), on_decision=1)  # type: ignore[arg-type]


def test_from_config_inline_and_file(basic: dict[str, Any]) -> None:
    inline = RBACGate.from_config({"tools": basic["tools"], "roles": basic["roles"]})
    assert inline.check(Ctx("search_docs"))["verdict"] == "allow"
    assert RBACGate.from_config({"version": 1, "roles": {"a": {"allow": ["x"]}}}).policy.role_names == ("a",)
    from_file = RBACGate.from_config({"policy": str(FIXTURES / "tool-rbac_en.toml")})
    assert from_file.check(Ctx("get_order", Principal(("normal",))))["verdict"] == "allow"
    assert RBACGate(FIXTURES / "basic.toml").policy.role_names


@pytest.mark.parametrize(
    ("section", "message"),
    [
        ({"role": {}}, "unknown key"),
        ({"policy": "a.toml", "roles": {}}, "not both"),
        ({"policy": ""}, "path"),
        ({"roles": {"a": {"allow": "x"}}}, "list"),
    ],
)
def test_from_config_errors(section: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        RBACGate.from_config(section)


def test_with_tooljigi(tmp_path: Path) -> None:
    tooljigi = pytest.importorskip("tooljigi")
    config = tmp_path / "tooljigi.toml"
    config.write_text(
        'version = 1\n\n[rbac]\ntools = ["search_docs", "get_user", "delete_user"]\n\n'
        '[rbac.roles.viewer]\nallow = ["search_docs", "get_*"]\n\n'
        '[rbac.roles.admin]\nallow = ["*"]\n',
        encoding="utf-8",
    )
    jigi = tooljigi.Jigi.from_file(config, gates=[RBACGate])
    with jigi.context({"id": "u1", "roles": ["viewer"]}):
        assert jigi.filter(["search_docs", "get_user", "delete_user"]) == ["search_docs", "get_user"]
        with pytest.raises(tooljigi.ToolDenied) as info:
            jigi.execute("delete_user", {}, lambda args: "deleted")
        assert info.value.decision.reason == "no_rule"
    with jigi.context({"id": "u2", "roles": ["admin"]}):
        assert jigi.execute("delete_user", {}, lambda args: "deleted") == "deleted"


@pytest.mark.parametrize("roles", [{"admin": 1}, ["admin", 1], 5, ["x"] * 300])
def test_roles_that_are_not_a_list_of_strings_are_refused(roles: object) -> None:
    """Re-review: a mapping used to count its keys as roles ({"admin": 1} -> admin)."""
    gate = RBACGate(Policy.from_dict({"version": 1, "roles": {"admin": {"allow": ["*"]}}}))
    assert gate.check(Ctx("delete_user", Principal(roles))) == {"verdict": "deny", "reason": "invalid_roles"}
    assert gate.check(Ctx("delete_user", Principal(("admin",))))["verdict"] == "allow"
    assert gate.check(Ctx("delete_user", Principal(None)))["verdict"] == "deny"
