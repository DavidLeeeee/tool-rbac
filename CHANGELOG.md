# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [0.1.0] - 2026-12-10

### Added

- `ToolGuard` with `context` / `acontext`, `check`, `is_allowed`, `filter` and `@protect`.
- TOML and JSON policy files with roles, `allow`, `deny` and `inherits`; strict validation at load time.
- Default-deny decisions with stable `Reason` codes and an `on_decision` audit hook.
- `tool-rbac validate` and `tool-rbac explain` CLI.
- Adapters: FastMCP middleware, LangGraph `ToolNode` interceptors, LangChain `create_agent` middleware.
