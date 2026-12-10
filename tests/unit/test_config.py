from __future__ import annotations

from pathlib import Path

import pytest

from tool_rbac import ConfigError, load_policy, parse_policy
from tool_rbac.config import MAX_FILE_BYTES

FIXTURES = Path(__file__).parents[1] / "fixtures"


@pytest.mark.parametrize("name", ["basic.toml", "basic.json"])
def test_load_fixture(name: str) -> None:
    policy = load_policy(FIXTURES / name)
    assert policy.role_names == ("admin", "analyst", "viewer")
    assert policy.decide(["analyst"], "get_user").allowed


def test_toml_and_json_are_equivalent() -> None:
    toml = load_policy(FIXTURES / "basic.toml")
    json = load_policy(str(FIXTURES / "basic.json"))
    for tool in sorted(toml.tools or ()):
        for role in toml.role_names:
            assert toml.decide([role], tool) == json.decide([role], tool)


def test_unsupported_extension(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("version: 1")
    with pytest.raises(ConfigError, match="unsupported file type"):
        load_policy(path)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read file"):
        load_policy(tmp_path / "nope.toml")


def test_too_large(tmp_path: Path) -> None:
    path = tmp_path / "big.toml"
    path.write_bytes(b"#" * (MAX_FILE_BYTES + 1))
    with pytest.raises(ConfigError, match="larger than"):
        load_policy(path)
    with pytest.raises(ConfigError, match="larger than"):
        parse_policy("#" * (MAX_FILE_BYTES + 1))


def test_not_utf8(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_bytes(b"version = 1\n# \xff\xfe")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_policy(path)


def test_invalid_toml() -> None:
    with pytest.raises(ConfigError, match="invalid TOML"):
        parse_policy("version = ")


def test_invalid_json() -> None:
    with pytest.raises(ConfigError, match="invalid JSON"):
        parse_policy("{", "json")


def test_json_duplicate_keys_rejected() -> None:
    with pytest.raises(ConfigError, match="duplicate key"):
        parse_policy('{"version": 1, "roles": {"a": {"allow": ["x"]}, "a": {"allow": ["*"]}}}', "json")


def test_json_nan_rejected() -> None:
    with pytest.raises(ConfigError, match="NaN"):
        parse_policy('{"version": NaN, "roles": {}}', "json")


def test_deeply_nested_input_is_rejected() -> None:
    # Whether this hits RecursionError or a plain decode error depends on the Python version and the
    # platform's C stack size (3.14 on Linux parses much deeper than on Windows). Either way: rejected.
    with pytest.raises(ConfigError, match="invalid JSON"):
        parse_policy("[" * 100_000, "json")
    with pytest.raises(ConfigError, match="invalid TOML"):
        parse_policy("x = " + "[" * 100_000)


@pytest.mark.parametrize(
    ("module", "fmt", "message"),
    [
        ("tool_rbac.config.json.loads", "json", "invalid JSON: nested too deeply"),
        ("tool_rbac.config.tomllib.loads", "toml", "invalid TOML: nested too deeply"),
    ],
)
def test_recursion_error_becomes_config_error(
    monkeypatch: pytest.MonkeyPatch, module: str, fmt: str, message: str
) -> None:
    def explode(*_: object, **__: object) -> object:
        raise RecursionError

    monkeypatch.setattr(module, explode)
    with pytest.raises(ConfigError, match=message):
        parse_policy("{}", fmt)


def test_unknown_format() -> None:
    with pytest.raises(ConfigError, match="unknown format"):
        parse_policy("", "yaml")


def test_toml_key_after_table_is_caught_with_location(tmp_path: Path) -> None:
    # A classic TOML mistake: `tools` after [roles.admin] belongs to that table.
    path = tmp_path / "p.toml"
    path.write_text('version = 1\n[roles.admin]\nallow = ["*"]\ntools = ["a"]\n')
    with pytest.raises(ConfigError, match=r"p\.toml: roles\.admin: unknown key\(s\) \['tools'\]"):
        load_policy(path)


def test_parse_without_source_keeps_message() -> None:
    with pytest.raises(ConfigError) as info:
        parse_policy('version = 1\n[roles.a]\nallow = ["bad name"]\n')
    assert info.value.where == "roles.a.allow[0]"


def test_role_written_as_top_level_table_gets_a_hint() -> None:
    text = 'version = 1\n[manager]\nallow = ["x"]\n'
    with pytest.raises(
        ConfigError, match=r"unknown top-level table 'manager': roles must be written as \[roles\.manager\]"
    ):
        parse_policy(text)


@pytest.mark.parametrize(
    "text",
    [
        "version = 1\n[manager]\nfoo = 1\n",  # not role-shaped
        "version = 1\n[manager]\n",  # empty table
        'version = 1\nmanager = "x"\n',  # not a table
    ],
)
def test_other_unknown_top_level_keys_keep_the_generic_error(text: str) -> None:
    with pytest.raises(ConfigError, match=r"unknown key\(s\) \['manager'\]"):
        parse_policy(text)


def test_top_level_role_hint_never_echoes_an_invalid_name() -> None:
    with pytest.raises(ConfigError, match=r"\[roles\.<name>\]"):
        parse_policy('version = 1\n["bad name"]\ndeny = ["x"]\n')
