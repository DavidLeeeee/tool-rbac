from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from tool_rbac import __version__
from tool_rbac.cli import main

FIXTURES = Path(__file__).parents[1] / "fixtures"
BASIC = str(FIXTURES / "basic.toml")


def test_validate_ok(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate", BASIC]) == 0
    out, err = capsys.readouterr()
    assert out.strip() == "ok: 3 roles, 5 tools"
    assert "warning: tool 'drop_database' is not allowed for any role" in err


def test_validate_strict_fails_on_warnings(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate", "--strict", BASIC]) == 1
    assert "--strict" in capsys.readouterr().err


def test_validate_without_tools(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "p.json"
    path.write_text('{"version": 1, "roles": {"a": {"allow": ["x"]}}}')
    assert main(["validate", str(path)]) == 0
    assert "no tools list" in capsys.readouterr().out


def test_validate_strict_requires_tools_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "p.json"
    path.write_text('{"version": 1, "roles": {"a": {"allow": ["x"]}}}')
    assert main(["validate", "--strict", str(path)]) == 1
    err = capsys.readouterr().err
    assert "no 'tools' list" in err
    assert "1 warning(s)" in err


def test_validate_strict_passes_with_tools_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "p.json"
    path.write_text('{"version": 1, "tools": ["x"], "roles": {"a": {"allow": ["x"]}}}')
    assert main(["validate", "--strict", str(path)]) == 0
    assert "ok: 1 roles, 1 tools" in capsys.readouterr().out


def test_validate_invalid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "p.toml"
    path.write_text("version = 2\n[roles]\n")
    assert main(["validate", str(path)]) == 1
    assert "unsupported version" in capsys.readouterr().err


def test_explain_tools_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", BASIC, "--role", "analyst"]) == 0
    out = capsys.readouterr().out
    assert "may call 4 of 5 tools" in out
    assert "  query_db" in out
    assert "drop_database" not in out


def test_explain_specific_tools(capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(
            ["explain", BASIC, "--role", "admin", "--role", "ghost", "--tool", "drop_database", "--tool", "x"]
        )
        == 0
    )
    out, err = capsys.readouterr()
    assert "DENY  drop_database  (admin.deny: drop_database)" in out
    assert "DENY  x  (tools: not declared)" in out
    assert "ghost" in err


def test_explain_wildcard_without_tools_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "p.toml"
    path.write_text('version = 1\n[roles.admin]\nallow = ["*"]\n')
    assert main(["explain", str(path), "--role", "admin", "--tool", "anything"]) == 0
    assert "ALLOW anything  (admin.allow: *)" in capsys.readouterr().out


def test_explain_without_tools_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "p.toml"
    path.write_text('version = 1\n[roles.a]\nallow = ["x", "y_*"]\ndeny = ["y_z"]\n')
    assert main(["explain", str(path), "--role", "a"]) == 0
    out = capsys.readouterr().out
    assert "allow: ['x', 'y_*']" in out
    assert "deny:  ['y_z']" in out


def test_explain_requires_role(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        main(["explain", BASIC])
    assert info.value.code == 2


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_python_dash_m() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "tool_rbac", "validate", BASIC], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0
    assert "ok:" in result.stdout
