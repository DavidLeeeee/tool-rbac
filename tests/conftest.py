from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

from tool_rbac import ToolGuard

FIXTURES = Path(__file__).parent / "fixtures"

BASIC: dict[str, Any] = {
    "version": 1,
    "tools": ["search_docs", "get_user", "query_db", "export_csv", "drop_database"],
    "roles": {
        "viewer": {"allow": ["search_docs", "get_*"]},
        "analyst": {"inherits": ["viewer"], "allow": ["query_db", "export_csv"]},
        "admin": {"allow": ["*"], "deny": ["drop_database"]},
    },
}


@pytest.fixture
def basic() -> dict[str, Any]:
    return copy.deepcopy(BASIC)


@pytest.fixture
def guard(basic: dict[str, Any]) -> ToolGuard:
    return ToolGuard.from_dict(basic, resolve_roles=lambda ctx: ctx["roles"])
