"""Bearer-token authentication as plain ASGI middleware."""

from __future__ import annotations

import json
from typing import Any

from .tokens import TokenRegistry

HEALTH_PATH = "/healthz"


class BearerAuthMiddleware:
    """Reject every HTTP request without ``Authorization: Bearer <token>`` of a known client.

    ``/healthz`` is answered without authentication and reveals nothing but "ok".
    Lifespan and other non-HTTP scopes are passed through unchanged. Which tools a
    client may use is enforced one layer further in, by the MCP server.
    """

    def __init__(self, app: Any, tokens: TokenRegistry) -> None:
        self.app = app
        self._tokens = tokens

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope.get("path") == HEALTH_PATH and scope.get("method") in ("GET", "HEAD"):
            await _respond(send, 200, b"ok", content_type=b"text/plain")
            return
        provided = b""
        for name, value in scope.get("headers", []):
            if name.lower() == b"authorization":
                provided = value
                break
        if self._tokens.lookup(provided) is None:
            body = json.dumps({"error": "unauthorized"}).encode()
            await _respond(send, 401, body, extra_headers=[(b"www-authenticate", b'Bearer realm="draftbox"')])
            return
        await self.app(scope, receive, send)


async def _respond(
    send: Any,
    status: int,
    body: bytes,
    *,
    content_type: bytes = b"application/json",
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    headers = [(b"content-type", content_type), (b"content-length", str(len(body)).encode())]
    headers += extra_headers or []
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
