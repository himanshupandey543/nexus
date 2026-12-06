"""MCP transport for the signed NEXUS agent policy gateway."""

from __future__ import annotations

import os
from typing import Any

from fastapi import HTTPException
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings

server = MCPServer(
    "NEXUS Gateway",
    version="0.1.0",
    instructions=(
        "Submit agent actions through nexus_gateway_execute. Every action must "
        "include the agent's Ed25519 signature and an authorized capability; "
        "MCP does not grant permissions or execute queued tasks."
    ),
)

_default_hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
_default_origins = [
    "http://127.0.0.1:*",
    "http://localhost:*",
    "http://[::1]:*",
]
_production = os.getenv("NEXUS_ENVIRONMENT", "development").lower() == "production"
_vercel_domains = [
    os.getenv(name, "").strip().removeprefix("https://").removesuffix("/")
    for name in ("VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_URL", "VERCEL_BRANCH_URL")
    if os.getenv(name, "").strip()
]
_allowed_hosts = [
    value.strip()
    for value in os.getenv("NEXUS_MCP_ALLOWED_HOSTS", "").split(",")
    if value.strip()
]
_allowed_origins = [
    value.strip()
    for value in os.getenv("NEXUS_MCP_ALLOWED_ORIGINS", "").split(",")
    if value.strip()
]
if _production and not _allowed_hosts:
    _allowed_hosts = _vercel_domains
if _production and not _allowed_origins:
    _allowed_origins = [f"https://{domain}" for domain in _vercel_domains]
if _production and (not _allowed_hosts or not _allowed_origins):
    raise RuntimeError(
        "NEXUS_MCP_ALLOWED_HOSTS and NEXUS_MCP_ALLOWED_ORIGINS must be set in production"
    )
transport_security = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=_allowed_hosts or _default_hosts,
    allowed_origins=_allowed_origins or _default_origins,
)


@server.tool()
def nexus_gateway_execute(
    organization_id: str,
    agent_id: str,
    capability_id: str,
    action: str,
    resource: str,
    request_id: str,
    nonce: str,
    timestamp: int,
    signature: str,
    amount_minor: int | None = None,
    approval_id: str | None = None,
) -> dict[str, Any]:
    """Execute a signed action through the same policy gateway as the REST API."""
    from app.main import AgentActionIn, SessionLocal, gateway_execute

    db = SessionLocal()
    try:
        body = AgentActionIn(
            organization_id=organization_id,
            agent_id=agent_id,
            capability_id=capability_id,
            action=action,
            resource=resource,
            request_id=request_id,
            nonce=nonce,
            timestamp=timestamp,
            signature=signature,
            amount_minor=amount_minor,
            approval_id=approval_id,
        )
        return gateway_execute(body, db)
    except HTTPException as error:
        db.rollback()
        raise ToolError(
            f"Gateway rejected action ({error.status_code}): {error.detail}"
        ) from error
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
