"""FastMCP server example. Run: pip install "tool-rbac[fastmcp]" && python examples/fastmcp_server.py

With HTTP auth configured, roles come from the access token's "roles" claim.
Over stdio there is no token, so this example gives unauthenticated callers the
"viewer" role. Return None instead to deny everything without a token.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from tool_rbac import ToolGuard
from tool_rbac.adapters.fastmcp import ToolRBACMiddleware


def roles_from_token(token: Any) -> list[str]:
    if token is None:
        return ["viewer"]
    roles = token.claims.get("roles", [])
    return roles if isinstance(roles, list) else []


guard = ToolGuard.from_file(Path(__file__).with_name("tool-rbac.toml"), resolve_roles=roles_from_token)

mcp = FastMCP("tool-rbac-demo")
mcp.add_middleware(ToolRBACMiddleware(guard))


@mcp.tool
def get_user(user_id: str) -> dict[str, str]:
    """Look up a user."""
    return {"id": user_id, "name": "Alice"}


@mcp.tool
def delete_user(user_id: str) -> str:
    """Delete a user. Hidden from and blocked for viewers."""
    return f"deleted {user_id}"


if __name__ == "__main__":
    mcp.run()
