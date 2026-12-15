from __future__ import annotations

import json
from pathlib import Path

import pytest

from tool_rbac.patterns import MAX_NAME_LENGTH, Pattern, is_valid_role_name, is_valid_tool_name


@pytest.mark.parametrize(
    "name",
    [
        "query_db",
        "get-user",
        "github__create_issue",
        "fs.read",
        "ns:tool",
        "a/b",
        "A1",
        "x" * MAX_NAME_LENGTH,
    ],
)
def test_valid_tool_names(name: str) -> None:
    assert is_valid_tool_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        " query_db",
        "query_db ",
        "query db",
        "query\ndb",
        "query\x00db",
        "quеry_db",  # Cyrillic 'e'
        "query_db​",  # zero-width space
        "get_*",
        "get_?",
        "x" * (MAX_NAME_LENGTH + 1),
        None,
        42,
        b"query_db",
    ],
)
def test_invalid_tool_names(name: object) -> None:
    assert not is_valid_tool_name(name)


def test_role_names() -> None:
    assert is_valid_role_name("team:data-eng.v2")
    assert not is_valid_role_name("a/b")
    assert not is_valid_role_name("")
    assert not is_valid_role_name(1)


def test_literal_pattern_is_exact_and_case_sensitive() -> None:
    p = Pattern.compile("query_db")
    assert p.is_literal
    assert p.matches("query_db")
    assert not p.matches("Query_DB")
    assert not p.matches("query_db2")


def test_star_and_question_mark() -> None:
    star = Pattern.compile("get_*")
    assert not star.is_literal
    assert star.matches("get_")
    assert star.matches("get_user.profile")
    assert not star.matches("GET_user")
    assert not star.matches("xget_user")
    q = Pattern.compile("tool_?")
    assert q.matches("tool_a")
    assert not q.matches("tool_ab")
    assert not q.matches("tool_")


def test_regex_metacharacters_are_literal() -> None:
    p = Pattern.compile("a.b*")
    assert p.matches("a.bcd")
    assert not p.matches("axbcd")


def test_brackets_are_not_character_classes() -> None:
    with pytest.raises(ValueError):
        Pattern.compile("tool_[ab]")


@pytest.mark.parametrize("raw", ["", "a b", "a\nb", "x" * (MAX_NAME_LENGTH + 1), "а"])
def test_invalid_patterns(raw: str) -> None:
    with pytest.raises(ValueError):
        Pattern.compile(raw)


def test_non_string_pattern() -> None:
    with pytest.raises(ValueError):
        Pattern.compile(1)  # type: ignore[arg-type]


def test_shared_name_rules() -> None:
    """The same cases as tooljigi's spec/names.json, so the rule cannot drift between the packages."""
    cases = json.loads((Path(__file__).parents[1] / "fixtures" / "names.json").read_text(encoding="utf-8"))
    assert all(is_valid_tool_name(name) for name in cases["valid"])
    assert not any(is_valid_tool_name(name) for name in cases["invalid"])
    for case in cases["patterns"]:
        pattern = Pattern.compile(case["pattern"])
        assert all(pattern.matches(name) for name in case["matches"])
        assert not any(pattern.matches(name) for name in case["rejects"])
    for raw in cases["invalid_patterns"]:
        with pytest.raises(ValueError):
            Pattern.compile(raw)
