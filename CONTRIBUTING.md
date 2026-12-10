# Contributing

Thanks for helping. A few ground rules keep tool-rbac small and safe.

## Setup

```bash
uv sync            # creates .venv with dev and adapter-test dependencies
uv run pytest      # all tests
uv run ruff check src tests examples && uv run ruff format src tests examples
uv run mypy        # strict type checking
```

## Rules

- **No runtime dependencies.** The core must import nothing outside the standard library. CI fails if a
  dependency appears. Framework code lives in `src/tool_rbac/adapters/` behind an optional extra.
- **Fail closed.** Every new code path that can fail must deny, never allow.
- **Tests first for security fixes.** Add a test that reproduces the bypass, then fix it.
- **100% coverage.** CI enforces line and branch coverage.
- **New adapters**: open an issue first. An adapter must filter tool lists, check every call before the
  tool body runs, and return a refusal in the framework's own format.

## Security issues

Never in a public issue or PR. See [SECURITY.md](SECURITY.md).
