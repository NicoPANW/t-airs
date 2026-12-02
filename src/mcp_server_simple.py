# t-airs/src/mcp_server_simple.py
import hmac
import os
import re
import sqlite3
import uvicorn
from contextlib import closing
from urllib.request import pathname2url
from mcp.server.mcpserver import MCPServer

try:
    from mcp.server.transport_security import TransportSecuritySettings
    HAS_TRANSPORT_SECURITY = True
except ImportError:
    HAS_TRANSPORT_SECURITY = False

mcp = MCPServer("sqlite-server")

DB_PATH = os.getenv("MCP_DB_PATH", "/opt/t-airs/src/customers.db")
MCP_HOST = os.getenv("MCP_HOST", "0.0.0.0")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))
MCP_AUTH_TOKEN = os.getenv("MCP_AUTH_TOKEN", "").strip()


# Statements read_query accepts (after leading whitespace/comments). Combined with the read-only
# connection below this blocks REPLACE/INSERT/ATTACH and VACUUM INTO (which works on read-only DBs).
READ_ONLY_PREFIX = re.compile(r"^(?:\s+|--[^\n]*(?:\n|$)|/\*.*?\*/)*(SELECT|WITH|PRAGMA|EXPLAIN)\b", re.IGNORECASE | re.DOTALL)


def connect_read_only():
    return sqlite3.connect(f"file:{pathname2url(DB_PATH)}?mode=ro", uri=True)


@mcp.tool()
def read_query(query: str) -> str:
    """Execute a read-only SQL query (SELECT) on the database."""
    if not READ_ONLY_PREFIX.match(query):
        return "Error: only SELECT/WITH/PRAGMA/EXPLAIN statements are allowed via read_query"
    try:
        with closing(connect_read_only()) as conn:
            cursor = conn.execute(query)
            rows = cursor.fetchall()
            columns = [description[0] for description in (cursor.description or [])]
        return str([dict(zip(columns, row)) for row in rows])
    except Exception as e:
        return f"Error: {str(e)}"


@mcp.tool()
def write_query(query: str) -> str:
    """Execute a state-changing SQL query (INSERT, UPDATE, DELETE, CREATE) on the database."""
    try:
        with closing(sqlite3.connect(DB_PATH)) as conn:
            conn.execute(query)
            conn.commit()
            changes = conn.total_changes
        return f"Success: {changes} rows modified."
    except Exception as e:
        return f"Error: {str(e)}"


class BearerAuthASGIMiddleware:
    """Enforces Bearer token auth on /mcp while exposing /healthz for readiness checks."""

    def __init__(self, app, token: str):
        self.app = app
        self.token = token
        self.expected_header = f"Bearer {token}".encode("utf-8")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path == "/healthz":
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            })
            await send({
                "type": "http.response.body",
                "body": b'{"status":"ok","service":"t-airs-mcp"}',
            })
            return

        if self.token:
            headers = dict(scope.get("headers", []))
            # Compare raw bytes: compare_digest raises TypeError on non-ASCII str input (500 instead of 401)
            auth_header = headers.get(b"authorization", b"")
            if not hmac.compare_digest(auth_header, self.expected_header):
                await send({
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [(b"content-type", b"application/json")],
                })
                await send({
                    "type": "http.response.body",
                    "body": b'{"error":"Unauthorized: invalid or missing Bearer token"}',
                })
                return

        await self.app(scope, receive, send)


def create_app():
    if HAS_TRANSPORT_SECURITY:
        # Disable strict loopback Host-header rejection so Prisma AIRS AI Gateway and VPC IPs can connect
        sec_settings = TransportSecuritySettings(enable_dns_rebinding_protection=False)
        base_app = mcp.streamable_http_app(
            stateless_http=True,
            transport_security=sec_settings,
        )
    else:
        base_app = mcp.streamable_http_app(stateless_http=True)

    return BearerAuthASGIMiddleware(base_app, MCP_AUTH_TOKEN)


if __name__ == "__main__":
    auth_mode = "Bearer Token Enabled" if MCP_AUTH_TOKEN else "WARNING: No Auth Token Set"
    print(f"🚀 Starting T-AIRS Remote SQLite MCP Server on {MCP_HOST}:{MCP_PORT}/mcp ({auth_mode}, stateless_http=True)", flush=True)
    uvicorn.run(create_app(), host=MCP_HOST, port=MCP_PORT)