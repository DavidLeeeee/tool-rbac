# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/): breaking changes to the public API or the policy schema
only happen in a new major version.

## [Unreleased]

## [1.1.2] - 2026-12-15

### Fixed

- `RBACGate` read the caller's roles loosely: it kept the string items of any iterable, so a mapping
  counted its keys as roles (`{"admin": 0}` gave `admin`) and non-string items were dropped silently.
  It now uses the same rules as `ToolGuard` (`normalize_roles`) and denies with `invalid_roles` when
  the roles are not a string or a list/tuple/set of strings. tooljigi always passes a tuple of
  strings, so tooljigi users see no change.

### Docs

- README: a Stability section (Semantic Versioning, reason codes are part of the API). SECURITY.md: the
  previous minor release also gets security fixes for six months; deprecation and Python support
  rules are written down.

## [1.1.1] - 2026-12-15

### Changed

- `ToolGuard` keeps its caller in one module-level ContextVar instead of creating one per guard (the
  Python docs advise against per-instance ContextVars: a context keeps each one alive).

### Tests

- Tool-name rules are checked against the same cases as tooljigi (`tests/fixtures/names.json`, a copy of
  tooljigi's `spec/names.json`), so the two packages cannot drift apart.

## [1.1.0] - 2026-12-14

### Added

- `RBACGate`: tool-rbac as a gate for [tooljigi](https://github.com/DavidLeeeee/tooljigi), following the Tool Call
  Decision Spec v1. `Jigi(gates=[RBACGate])` reads the `[rbac]` section of tooljigi.toml (inline `tools` and
  `roles`, or `policy = "tool-rbac.toml"`) and takes the caller's roles from `principal.roles`. tool-rbac still
  has no dependency on tooljigi; the existing API is unchanged.

## [1.0.0] - 2026-12-10

First public release. The public API (`ToolGuard`, `Decision`, `Reason`, `Policy`, the errors and the
adapters) and policy schema `version = 1` are stable from this release on.

### Added

- `ToolGuard` with `context` / `acontext`, `check`, `is_allowed`, `filter` and `@protect`
  (sync and async). `filter` names a `@guard.protect("name")` function by its protect name, so the
  visible list and the execution check always agree.
- TOML and JSON policy files with roles, `allow`, `deny` and `inherits`; strict validation at load time,
  including a hint when a role is written as a top-level `[name]` table instead of `[roles.name]`.
- Default-deny decisions with stable `Reason` codes and an `on_decision` audit hook. When a policy
  declares `tools`, any tool not in that list is always denied (`reason="no_rule"`,
  `matched="tools: not declared"`), even by `allow = ["*"]`.
- `tool-rbac validate` (with `--strict`, which also requires a `tools` list) and `tool-rbac explain` CLI.
- Adapters: FastMCP middleware, LangGraph `ToolNode` interceptors, LangChain `create_agent` middleware.
- JSON Schema for editor completion, and commented example policies in English and Korean.

[Unreleased]: https://github.com/DavidLeeeee/tool-rbac/compare/v1.1.2...HEAD
[1.1.2]: https://github.com/DavidLeeeee/tool-rbac/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/DavidLeeeee/tool-rbac/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/DavidLeeeee/tool-rbac/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/DavidLeeeee/tool-rbac/releases/tag/v1.0.0
