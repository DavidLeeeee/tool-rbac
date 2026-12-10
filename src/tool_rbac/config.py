"""Loading policy files (TOML or JSON) with the standard library only."""

from __future__ import annotations

import json
import os
import tomllib
from typing import Any

from tool_rbac.errors import ConfigError
from tool_rbac.policy import Policy

__all__ = ["MAX_FILE_BYTES", "load_policy", "parse_policy"]

MAX_FILE_BYTES = 1_048_576
"""Policy files larger than 1 MiB are rejected."""

_FORMATS = {".toml": "toml", ".json": "json"}


def load_policy(path: str | os.PathLike[str]) -> Policy:
    """Read and validate a policy file. The format is chosen by extension.

    Supported: ``.toml`` (recommended) and ``.json``.
    """
    fspath = os.fspath(path)
    suffix = os.path.splitext(fspath)[1].lower()
    fmt = _FORMATS.get(suffix)
    if fmt is None:
        raise ConfigError(f"unsupported file type {suffix!r}; use .toml or .json", where=fspath)
    try:
        with open(fspath, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read file: {exc.strerror or exc}", where=fspath) from None
    if len(raw) > MAX_FILE_BYTES:
        raise ConfigError(f"file is larger than {MAX_FILE_BYTES} bytes", where=fspath)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("file is not valid UTF-8", where=fspath) from None
    return parse_policy(text, fmt, source=fspath)


def parse_policy(text: str, fmt: str = "toml", *, source: str | None = None) -> Policy:
    """Parse policy *text* in ``"toml"`` or ``"json"`` format and validate it."""
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise ConfigError(f"policy is larger than {MAX_FILE_BYTES} bytes", where=source)
    data: Any
    if fmt == "toml":
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"invalid TOML: {exc}", where=source) from None
        except RecursionError:
            raise ConfigError("invalid TOML: nested too deeply", where=source) from None
    elif fmt == "json":
        try:
            data = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constants)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ConfigError(f"invalid JSON: {exc}", where=source) from None
        except RecursionError:
            raise ConfigError("invalid JSON: nested too deeply", where=source) from None
    else:
        raise ConfigError(f"unknown format {fmt!r}; use 'toml' or 'json'", where=source)
    try:
        return Policy.from_dict(data)
    except ConfigError as exc:
        if source is None:
            raise
        raise ConfigError(str(exc), where=source) from None


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not allowed")
