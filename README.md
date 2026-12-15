# tool-rbac

**Zero-dependency, role-based permissions for AI agent tool calls.**
One TOML file decides which roles may call which tools. Forbidden tools are hidden from the model *and* blocked in code before they run — no policy server, no policy language, no database changes.

[![PyPI](https://img.shields.io/pypi/v/tool-rbac)](https://pypi.org/project/tool-rbac/)
[![Python](https://img.shields.io/pypi/pyversions/tool-rbac)](https://pypi.org/project/tool-rbac/)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

```bash
pip install tool-rbac                 # core: standard library only
pip install "tool-rbac[fastmcp]"      # + FastMCP middleware
pip install "tool-rbac[langgraph]"    # + LangGraph ToolNode interceptors
pip install "tool-rbac[langchain]"    # + LangChain create_agent middleware
```

## Why

Telling the model *"only admins may call `delete_user`"* in a prompt is a request, not a control: prompt injection or a plain mistake gets past it. tool-rbac enforces permissions in code, at two points:

1. **Filter** — the model only sees tools the current user may use.
2. **Guard** — every call is re-checked right before the tool body runs. Even if the model asks for a tool it was never shown, the body does not execute. *This is the security boundary.*

## Quick start

Save the policy as **`tool-rbac.toml`** in your project root. Any name works as long as it ends in `.toml` or `.json`, but this is the conventional one.
Full, commented examples with several roles: [English](https://github.com/DavidLeeeee/tool-rbac/blob/main/tests/fixtures/tool-rbac_en.toml) · [한국어](https://github.com/DavidLeeeee/tool-rbac/blob/main/tests/fixtures/tool-rbac_ko.toml).

`tool-rbac.toml`:

```toml
version = 1
# Optional but recommended: list your tools. Any tool NOT listed is always denied,
# even for `allow = ["*"]`, and patterns are checked for typos.
# Keep top-level keys ABOVE the first [table] - TOML puts later keys inside that table.
tools = ["search_docs", "get_user", "query_db", "delete_user"]

[roles.viewer]
allow = ["search_docs", "get_*"]

[roles.analyst]
inherits = ["viewer"]
allow = ["query_db"]

[roles.admin]
allow = ["*"]
```

```python
from tool_rbac import ToolGuard, ToolDenied

# You decide where roles come from: a DB column, a JWT claim, a constant...
guard = ToolGuard.from_file("tool-rbac.toml", resolve_roles=lambda user: user.roles)

@guard.protect                      # checked right before the body runs
def delete_user(user_id: str) -> None:
    ...

with guard.context(current_user):   # one context per request (thread- and asyncio-safe)
    visible = guard.filter(all_tools)   # (1) what the model may see
    delete_user("u1")                   # (2) raises ToolDenied unless allowed
```

No context, no roles, an unknown role, or a failing resolver → **denied**. There is no setting to make the default "allow".

A relative path is resolved against the current working directory, which differs between servers, tests and containers. Build it from your code's location instead (a missing file stops startup; it never opens access):

```python
from pathlib import Path

guard = ToolGuard.from_file(Path(__file__).resolve().parent / "tool-rbac.toml", resolve_roles=...)
```

## Rules

For the caller's roles (unknown roles are ignored), in order:

1. Invalid tool name → deny (`invalid_tool`); with `RBACGate`, roles that are not a string or a list of strings → deny (`invalid_roles`)
2. No known role → deny (`no_role`)
3. A `tools` list is declared and does not name the tool → deny (`no_rule`, matched `"tools: not declared"`)
4. Any `deny` pattern matches → deny (`denied_by_rule`) — deny always wins, across all roles
5. Any `allow` pattern matches → **allow** (`allowed`)
6. Otherwise → deny (`no_rule`)

| Key | Meaning |
| --- | --- |
| `version` | Required. Must be `1`. |
| `tools` | Optional. Every tool name your app registers. When present, tools not in it are always denied, and patterns are checked for typos. Leave it out only if tool names are not known up front (e.g. dynamically mounted MCP servers). |
| `roles.<name>.allow` | Tool names or patterns this role may call. |
| `roles.<name>.deny` | Tool names or patterns this role may never call. Wins over any `allow`. |
| `roles.<name>.inherits` | Roles whose `allow` and `deny` this role also gets. |

**Patterns** support `*` (any run of characters) and `?` (one character) only. Matching is exact and case-sensitive on every OS (not `fnmatch`). Tool names may contain `A-Z a-z 0-9 _ . : / -`; any other name (spaces, Unicode look-alikes, control characters) is denied.

Roles are written as `[roles.<name>]` tables. A role written as a top-level `[manager]` table is rejected with a hint.

### Users with several roles: deny always wins

A user's roles are combined: allows add up, but **a `deny` in any of them blocks the tool for that user**, even if another role allows it. With

```toml
[roles.manager]
inherits = ["normal"]
deny = ["get_user"]

[roles.admin]
allow = ["*"]
```

a user holding both `manager` and `admin` **cannot** call `get_user`. To avoid surprises:

- Use `deny` only for tools a role must never reach, whatever else the user holds (e.g. `delete_user` from the agent).
- To give a role *less* than another, list fewer tools in its `allow` instead of inheriting everything and denying some.
- Check real combinations with `tool-rbac explain tool-rbac.toml --role manager --role admin`.

Policies can also be JSON (`.json`) or a Python dict (`ToolGuard.from_dict`). Everything is validated at load time: unknown keys, wrong types, inheritance cycles and over-deep chains stop your app from starting instead of silently mis-authorizing.

## Framework adapters

### FastMCP (MCP servers)

```python
from fastmcp import FastMCP
from tool_rbac import ToolGuard
from tool_rbac.adapters.fastmcp import ToolRBACMiddleware

# The resolver receives the request's AccessToken (None if unauthenticated).
guard = ToolGuard.from_file(
    "tool-rbac.toml",
    resolve_roles=lambda token: token.claims.get("roles") if token else None,
)
mcp = FastMCP("my-server")
mcp.add_middleware(ToolRBACMiddleware(guard))
```

`tools/list` is filtered and `tools/call` is checked before the tool runs. Use `context_from=` to build the caller from the middleware context instead of the token. Without authentication (e.g. stdio) everything is denied unless your resolver returns a role for `None`.

### LangChain `create_agent`

```python
from langchain.agents import create_agent
from tool_rbac.adapters.langchain import ToolRBACMiddleware

agent = create_agent(
    model,
    tools=tools,
    middleware=[ToolRBACMiddleware(guard, context_from=lambda runtime: runtime.context)],
)
agent.invoke({"messages": [...]}, context=current_user)
```

One middleware removes forbidden tools from every model request and turns forbidden calls into an error `ToolMessage` the model can read.

### LangGraph `ToolNode`

```python
from langgraph.prebuilt import ToolNode
from tool_rbac.adapters.langgraph import tool_node_kwargs

node = ToolNode(tools, **tool_node_kwargs(guard))

with guard.context(current_user):
    llm_with_tools = llm.bind_tools(guard.filter(tools))
    graph.invoke(...)
```

### tooljigi (several gates together)

tool-rbac works on its own. When you also want an audit log, budgets, approvals or argument checks,
[tooljigi](https://github.com/DavidLeeeee/tooljigi) chains them, and `RBACGate` plugs tool-rbac in
(tool-rbac does not depend on tooljigi):

```toml
# tooljigi.toml - the same roles as tool-rbac.toml, under [rbac]
version = 1

[rbac]
tools = ["search_docs", "get_user", "delete_user"]

[rbac.roles.viewer]
allow = ["search_docs", "get_*"]
```

```python
from tooljigi import Jigi
from tool_rbac import RBACGate

jigi = Jigi.from_file("tooljigi.toml", gates=[RBACGate])   # or: [rbac] policy = "tool-rbac.toml"
```

Roles come from tooljigi's caller (`principal.roles`). The gate allows what the policy allows and
denies everything else.

### Anything else

`guard.filter(tools)` takes strings, objects with a `.name`, or functions (the `@guard.protect("name")` name, else `__name__`); pass `name=` for anything else. `@guard.protect` works on sync and async functions.

## More

```python
guard = ToolGuard.from_file(
    "tool-rbac.toml",
    resolve_roles=load_roles,           # may be async: use `async with guard.acontext(ctx)`
    on_decision=audit_log,              # receives every Decision; errors in it never change a result
    on_deny="message",                  # return a refusal string instead of raising ToolDenied
)

decision = guard.check("query_db")      # Decision(allowed, tool, roles, reason, matched)
decision.matched                        # e.g. "analyst.allow: query_db"
```

The default refusal text says only that permission is denied; it never reveals which roles could call the tool.

### CLI

```bash
tool-rbac validate tool-rbac.toml            # exit 1 if invalid; --strict also fails on warnings
                                             # and on a missing `tools` list
tool-rbac explain tool-rbac.toml --role analyst
tool-rbac explain tool-rbac.toml --role admin --tool drop_database
```

## What tool-rbac does not do

- **Authentication.** Your app decides who the user is; tool-rbac only maps roles to tools.
- **Argument checks.** An allowed `query_db` can still receive a dangerous query. Validate arguments inside the tool.
- **Row-level access.** "Users may only read their own orders" belongs in the tool's data access.
- **Calls that bypass the guard.** Only calls that go through `@guard.protect` or an adapter are enforced.

If you need attribute- or relationship-based policies, look at [Cerbos](https://www.cerbos.dev/), [OpenFGA](https://openfga.dev/) or [OPA](https://www.openpolicyagent.org/). tool-rbac is for teams where a few roles are enough and a policy server is overkill.

## Security

- Zero runtime dependencies: nothing third-party is pulled into your environment.
- No `eval`, `exec`, `pickle`, dynamic imports or network access. The policy is data only.
- Releases are built in GitHub Actions and published with PyPI Trusted Publishing and build attestations.

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## Stability

tool-rbac follows [Semantic Versioning](https://semver.org/). The public API is everything exported in `__all__`, the policy file format (`version = 1`), the `[rbac]` section and the `tool-rbac` CLI. Breaking changes come only in a new major version; something to be removed first warns (`DeprecationWarning`) for at least one minor release. Security fixes go to the latest minor release, and for six months to the one before it (see [SECURITY.md](SECURITY.md)). Reason codes (`allowed`, `no_role`, `no_rule`, `denied_by_rule`, `invalid_tool`, `invalid_roles`) are part of the API; the matched rule after them is not.

## License

[Apache-2.0](LICENSE)
