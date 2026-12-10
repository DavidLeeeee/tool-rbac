from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tool_rbac import Reason, load_policy
from tool_rbac.patterns import MAX_NAME_LENGTH

ROOT = Path(__file__).parents[2]
FIXTURES = ROOT / "tests" / "fixtures"
# Same policy, comments in Korean / English. Users save theirs as `tool-rbac.toml`.
LANGS = ["ko", "en"]


def test_basic_example_runs() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "basic.py")], capture_output=True, text=True, check=True
    )
    assert "alice ['analyst']" in result.stdout
    assert "delete_user -> blocked (no_rule)" in result.stdout
    assert "query_db -> rows for 'select 1'" in result.stdout


def test_example_policy_is_valid() -> None:
    policy = load_policy(ROOT / "examples" / "tool-rbac.toml")
    assert policy.decide(["admin"], "delete_user").allowed
    assert not policy.decide(["admin"], "drop_database").allowed


@pytest.mark.parametrize(
    ("roles", "expected"),
    [
        (["normal"], ["get_order", "get_user", "search_docs"]),
        (["manager"], ["export_csv", "get_order", "refund_order", "search_docs", "update_order"]),
        (["auditor"], ["export_csv", "get_order", "get_user"]),
        (["admin"], ["export_csv", "get_order", "get_user", "refund_order", "search_docs", "update_order"]),
        (["normal", "auditor"], ["export_csv", "get_order", "get_user", "search_docs"]),
        # deny wins across roles: manager's deny of get_user also applies alongside admin.
        (["manager", "admin"], ["export_csv", "get_order", "refund_order", "search_docs", "update_order"]),
        (["intern"], []),
        ([], []),
    ],
)
@pytest.mark.parametrize("lang", LANGS)
def test_policy_fixture(lang: str, roles: list[str], expected: list[str]) -> None:
    policy = load_policy(FIXTURES / f"tool-rbac_{lang}.toml")
    assert list(policy.allowed_tools(roles)) == expected


@pytest.mark.parametrize("lang", LANGS)
def test_policy_fixture_reasons(lang: str) -> None:
    policy = load_policy(FIXTURES / f"tool-rbac_{lang}.toml")
    assert policy.decide(["manager"], "get_user").matched == "manager.deny: get_user"
    assert policy.decide(["manager"], "get_order").matched == "normal.allow: get_*"
    assert policy.decide(["normal"], "refund_order").reason is Reason.NO_RULE
    assert policy.warnings == ("tool 'delete_user' is not allowed for any role",)


def test_policy_fixtures_differ_only_in_comments() -> None:
    def strip(lang: str) -> list[str]:
        lines = (FIXTURES / f"tool-rbac_{lang}.toml").read_text(encoding="utf-8").splitlines()
        code = (line.split("#", 1)[0].rstrip() for line in lines)
        return [line for line in code if line]

    assert strip("ko") == strip("en")


def test_schema_matches_library_limits() -> None:
    schema = json.loads((ROOT / "schema" / "tool-rbac.schema.json").read_text())
    assert schema["properties"]["version"]["const"] == 1
    assert f"{{1,{MAX_NAME_LENGTH}}}" in schema["$defs"]["toolName"]["pattern"]
