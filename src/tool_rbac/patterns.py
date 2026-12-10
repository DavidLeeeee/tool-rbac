"""Tool-name patterns.

Deliberately not :mod:`fnmatch`: ``fnmatch.fnmatch`` is case-insensitive on
Windows and supports ``[...]`` character classes. Here matching is always
exact and case-sensitive, and the only wildcards are ``*`` and ``?``.

Tool names may only contain ``A-Z a-z 0-9 _ . : / -``. Anything else
(spaces, Unicode look-alikes, control characters) is rejected, so a name can
never slip past a rule by looking like another name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = [
    "MAX_NAME_LENGTH",
    "Pattern",
    "is_valid_role_name",
    "is_valid_tool_name",
]

MAX_NAME_LENGTH = 256

_NAME_CHARS = r"A-Za-z0-9_.:/\-"
_TOOL_NAME = re.compile(rf"[{_NAME_CHARS}]+")
_PATTERN = re.compile(rf"[{_NAME_CHARS}*?]+")
_ROLE_NAME = re.compile(r"[A-Za-z0-9_.:\-]+")


def is_valid_tool_name(name: object) -> bool:
    """Return ``True`` if *name* is a string tool-rbac can match safely."""
    return (
        isinstance(name, str) and 0 < len(name) <= MAX_NAME_LENGTH and _TOOL_NAME.fullmatch(name) is not None
    )


def is_valid_role_name(name: object) -> bool:
    """Return ``True`` if *name* is a valid role name in a policy file."""
    return (
        isinstance(name, str) and 0 < len(name) <= MAX_NAME_LENGTH and _ROLE_NAME.fullmatch(name) is not None
    )


@dataclass(frozen=True, slots=True)
class Pattern:
    """A compiled tool-name pattern such as ``query_db``, ``get_*`` or ``*``."""

    raw: str
    _regex: re.Pattern[str] | None

    @classmethod
    def compile(cls, raw: str) -> Pattern:
        """Compile *raw*. Raises :class:`ValueError` if it is not a valid pattern."""
        if not isinstance(raw, str):
            raise ValueError(f"pattern must be a string, got {type(raw).__name__}")
        if not 0 < len(raw) <= MAX_NAME_LENGTH:
            raise ValueError(f"pattern length must be 1..{MAX_NAME_LENGTH}")
        if _PATTERN.fullmatch(raw) is None:
            raise ValueError(
                f"pattern {raw!r} may only contain letters, digits, '_', '.', ':', '/', '-' "
                "and the wildcards '*' and '?'"
            )
        if "*" not in raw and "?" not in raw:
            return cls(raw, None)
        parts: list[str] = []
        for char in raw:
            if char == "*":
                parts.append(f"[{_NAME_CHARS}]*")
            elif char == "?":
                parts.append(f"[{_NAME_CHARS}]")
            else:
                parts.append(re.escape(char))
        return cls(raw, re.compile("".join(parts)))

    @property
    def is_literal(self) -> bool:
        """``True`` if the pattern has no wildcard."""
        return self._regex is None

    def matches(self, name: str) -> bool:
        """Return ``True`` if *name* matches. *name* must already be a valid tool name."""
        if self._regex is None:
            return name == self.raw
        return self._regex.fullmatch(name) is not None
