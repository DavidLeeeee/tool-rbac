from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from tool_rbac import load_policy
from tool_rbac.patterns import MAX_NAME_LENGTH

ROOT = Path(__file__).parents[2]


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


def test_schema_matches_library_limits() -> None:
    schema = json.loads((ROOT / "schema" / "tool-rbac.schema.json").read_text())
    assert schema["properties"]["version"]["const"] == 1
    assert f"{{1,{MAX_NAME_LENGTH}}}" in schema["$defs"]["toolName"]["pattern"]
